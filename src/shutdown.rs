// SPDX-License-Identifier: MIT

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
};

use crate::NetlinkProtoError;

/// State shared between a [`Connection`](crate::Connection) and its
/// [`ConnectionHandle`](crate::ConnectionHandle).
///
/// The `Connection` records why it stopped, so that handles can observe the
/// terminal error through
/// [`ConnectionHandle::closed`](crate::ConnectionHandle::closed).
#[derive(Debug)]
pub(crate) struct Shared {
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    terminal: Terminal,
    shutdown_requested: bool,
    closed_wakers: Vec<Waker>,
    connection_waker: Option<Waker>,
}

#[derive(Debug)]
enum Terminal {
    Running,
    Closed {
        error: Option<Arc<NetlinkProtoError>>,
    },
}

impl Wake for Shared {
    fn wake(self: Arc<Self>) {
        let waker = self.lock().connection_waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Shared {
    pub(crate) fn new() -> Self {
        Shared {
            state: Mutex::new(State {
                terminal: Terminal::Running,
                shutdown_requested: false,
                closed_wakers: Vec::new(),
                connection_waker: None,
            }),
        }
    }

    /// Channel senders can retain the receiver's waker after it is dropped.
    /// Give the channels a forwarding waker so `set_closed` can release the
    /// connection task even when handles and streams outlive it.
    pub(crate) fn channel_waker(self: &Arc<Self>, task: &Waker) -> Waker {
        // Cloning or dropping a waker can call back into the handle.
        let task = task.clone();
        let previous = self.lock().connection_waker.replace(task);
        drop(previous);
        Waker::from(self.clone())
    }

    /// Request a graceful shutdown, waking the connection future.
    pub(crate) fn request_shutdown(&self) {
        let waker = {
            let mut state = self.lock();
            if state.shutdown_requested
                || !matches!(state.terminal, Terminal::Running)
            {
                return;
            }
            state.shutdown_requested = true;
            state.connection_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn shutdown_requested(&self) -> bool {
        self.lock().shutdown_requested
    }

    /// Record that the connection terminated, waking every observer.
    ///
    /// Only the first call has an effect; subsequent calls (for instance from
    /// `Connection::drop`) are ignored.
    pub(crate) fn set_closed(&self, error: Option<NetlinkProtoError>) {
        let (wakers, connection_waker) = {
            let mut state = self.lock();
            if !matches!(&state.terminal, Terminal::Running) {
                return;
            }
            state.terminal = Terminal::Closed {
                error: error.map(Arc::new),
            };
            (
                std::mem::take(&mut state.closed_wakers),
                state.connection_waker.take(),
            )
        };
        drop(connection_waker);
        for waker in wakers {
            waker.wake();
        }
    }

    fn poll_closed(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Arc<NetlinkProtoError>>> {
        let waker = cx.waker().clone();
        let mut state = self.lock();
        match &state.terminal {
            Terminal::Running => {
                if !state
                    .closed_wakers
                    .iter()
                    .any(|registered| registered.will_wake(&waker))
                {
                    state.closed_wakers.push(waker);
                }
                Poll::Pending
            }
            Terminal::Closed { error } => {
                Poll::Ready(error.clone().map_or(Ok(()), Err))
            }
        }
    }

    /// The error that made the connection stop, if one is known.
    pub(crate) fn terminal_error(&self) -> Option<NetlinkProtoError> {
        let state = self.lock();
        match &state.terminal {
            Terminal::Closed { error: Some(error) } => Some(error.duplicate()),
            _ => None,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Future completed once the connection has terminated.
///
/// It resolves to the terminal error, or `Ok(())` if the connection shut down
/// cleanly.
#[derive(Debug)]
pub(crate) struct Closed {
    shared: Arc<Shared>,
}

impl Closed {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        Closed { shared }
    }
}

impl Future for Closed {
    type Output = Result<(), Arc<NetlinkProtoError>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.shared.poll_closed(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Wake, Waker},
    };

    use super::Shared;

    struct TrackingWaker {
        dropped: Arc<AtomicBool>,
        woken: AtomicBool,
    }

    impl TrackingWaker {
        fn new(dropped: Arc<AtomicBool>) -> Arc<Self> {
            Arc::new(Self {
                dropped,
                woken: AtomicBool::new(false),
            })
        }
    }

    impl Wake for TrackingWaker {
        fn wake(self: Arc<Self>) {
            self.woken.store(true, Ordering::SeqCst);
        }
    }

    impl Drop for TrackingWaker {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn requesting_shutdown_wakes_registered_connection() {
        let shared = Arc::new(Shared::new());
        let tracker = TrackingWaker::new(Arc::new(AtomicBool::new(false)));
        let waker = Waker::from(tracker.clone());
        let _ = shared.channel_waker(&waker);
        assert!(!shared.shutdown_requested());

        shared.request_shutdown();

        assert!(tracker.woken.load(Ordering::SeqCst));
        assert!(shared.shutdown_requested());
    }

    #[test]
    fn replacing_waker_allows_reentrant_shutdown() {
        struct ShutdownOnDrop(Arc<Shared>);

        impl Wake for ShutdownOnDrop {
            fn wake(self: Arc<Self>) {
                panic!("shutdown must wake the replacement task");
            }
        }

        impl Drop for ShutdownOnDrop {
            fn drop(&mut self) {
                // Fail instead of deadlocking if the lock is still held.
                assert!(self.0.state.try_lock().is_ok());
                self.0.request_shutdown();
            }
        }

        let shared = Arc::new(Shared::new());
        {
            let waker = Waker::from(Arc::new(ShutdownOnDrop(shared.clone())));
            let _ = shared.channel_waker(&waker);
        }
        let tracker = TrackingWaker::new(Arc::new(AtomicBool::new(false)));
        let waker = Waker::from(tracker.clone());
        let _ = shared.channel_waker(&waker);
        assert!(tracker.woken.load(Ordering::SeqCst));
    }

    #[test]
    fn closing_drops_registered_connection_waker() {
        let shared = Arc::new(Shared::new());
        let dropped = Arc::new(AtomicBool::new(false));

        {
            let waker = Waker::from(TrackingWaker::new(dropped.clone()));
            let _ = shared.channel_waker(&waker);
        }

        shared.set_closed(None);

        assert!(dropped.load(Ordering::SeqCst));
    }
}
