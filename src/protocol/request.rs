// SPDX-License-Identifier: MIT

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::sys::SocketAddr;

/// Identifies one request and tracks whether its response stream was closed.
#[derive(Debug, Clone)]
pub(crate) struct RequestToken {
    cancelled: Arc<AtomicBool>,
}

impl RequestToken {
    pub(crate) fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Mark this request as cancelled.
    ///
    /// Returns `true` only for the first call.
    pub(crate) fn cancel(&self) -> bool {
        !self.cancelled.swap(true, Ordering::Relaxed)
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub(crate) fn is_same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cancelled, &other.cancelled)
    }
}

impl Default for RequestToken {
    fn default() -> Self {
        Self::new()
    }
}

/// A message that has already been encoded, together with the metadata needed
/// to match its response once it has been sent.
#[derive(Debug)]
pub(crate) struct OutgoingMessage {
    /// The encoded netlink message.
    pub buffer: Vec<u8>,
    /// The sequence number assigned to this message.
    pub sequence_number: u32,
    /// Whether an acknowledgment was requested for this message.
    pub expecting_ack: bool,
    /// Whether a response is expected for this message.
    pub expects_response: bool,
}

#[derive(Debug)]
pub(crate) struct Request<M> {
    pub metadata: M,
    pub messages: Box<[OutgoingMessage]>,
    pub destination: SocketAddr,
    /// Identifies this request so that a terminal error is delivered once per
    /// request, even when it contains several messages.
    pub token: RequestToken,
}
