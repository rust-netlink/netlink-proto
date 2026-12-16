// SPDX-License-Identifier: MIT

use std::{
    fmt::Debug,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures_channel::mpsc::{UnboundedReceiver, UnboundedSender};
use futures_util::{Future, Sink, Stream};
use log::{trace, warn};
use netlink_packet_core::{
    NetlinkDeserializable, NetlinkMessage, NetlinkMessagePayload,
    NetlinkPayload,
};

use crate::{
    NetlinkProtoError, Protocol, Request, RequestToken, Response,
    UnsolicitedItem,
    codecs::{NetlinkCodec, NetlinkMessageCodec},
    framed::NetlinkFramed,
    shutdown::Shared,
    sys::AsyncSocket,
};

const MAX_MESSAGES_PER_POLL: usize = 64;

#[cfg(all(not(feature = "tokio_socket"), feature = "async_io_socket"))]
pub(crate) use netlink_sys::AsyncIoSocket as DefaultSocket;
#[cfg(feature = "tokio_socket")]
pub(crate) use netlink_sys::TokioSocket as DefaultSocket;
#[cfg(not(any(feature = "tokio_socket", feature = "async_io_socket")))]
pub(crate) type DefaultSocket = ();

/// Fallible connection to a netlink socket, running in the background.
///
/// [`ConnectionHandle`](struct.ConnectionHandle.html) are used to pass new
/// requests to the `Connection`, that in turn, sends them through the netlink
/// socket.
///
/// Any socket read or write error is fatal: the connection stops, its
/// [`Future`](std::future::Future) resolves to `Err`, in-flight request streams
/// receive that error as their final item, and
/// [`ConnectionHandle::closed`](crate::ConnectionHandle::closed) resolves with
/// it. Once it has stopped, new requests made through the
/// [`ConnectionHandle`](crate::ConnectionHandle) fail with the same error when
/// it is known, or with [`NetlinkProtoError::ConnectionClosed`] otherwise.
///
/// Encode errors are not fatal: they are reported synchronously by the
/// [`ConnectionHandle`](crate::ConnectionHandle) method that submits the
/// request.
///
/// See [Closing a connection](crate#closing-a-connection) for how the
/// connection terminates cleanly.
pub struct Connection<T, S = DefaultSocket, C = NetlinkCodec>
where
    T: Debug + NetlinkMessagePayload + NetlinkDeserializable,
{
    socket: NetlinkFramed<T, S, C>,
    protocol: Protocol<
        T,
        UnboundedSender<Result<NetlinkMessage<T>, NetlinkProtoError>>,
    >,
    /// Channel used by the user to pass requests to the connection.
    requests_rx: Option<UnboundedReceiver<Request<T>>>,
    /// Requests whose response stream was closed before a reply arrived.
    cancellations_rx: Option<UnboundedReceiver<RequestToken>>,
    /// Channel used to transmit to the ConnectionHandle the unsolicited
    /// messages received from the socket (multicast messages for instance).
    unsolicited_messages_tx: Option<UnboundedSender<UnsolicitedItem<T>>>,
    /// Signals when the unsolicited stream is closed or dropped.
    unsolicited_close_rx: Option<UnboundedReceiver<()>>,
    shared: Arc<Shared>,
    socket_closed: bool,
    forward_noop: bool,
    forward_done: bool,
    forward_ack: bool,
}

impl<T, S, C> Connection<T, S, C>
where
    T: Debug + NetlinkMessagePayload + NetlinkDeserializable + Unpin,
    S: AsyncSocket,
    C: NetlinkMessageCodec,
{
    pub(crate) fn new(
        requests_rx: UnboundedReceiver<Request<T>>,
        cancellations_rx: UnboundedReceiver<RequestToken>,
        unsolicited_messages_tx: UnboundedSender<UnsolicitedItem<T>>,
        unsolicited_close_rx: UnboundedReceiver<()>,
        shared: Arc<Shared>,
        protocol: i32,
    ) -> Result<Self, NetlinkProtoError> {
        let socket = S::new(protocol)?;
        Ok(Connection {
            socket: NetlinkFramed::new(socket),
            protocol: Protocol::new(),
            requests_rx: Some(requests_rx),
            cancellations_rx: Some(cancellations_rx),
            unsolicited_messages_tx: Some(unsolicited_messages_tx),
            unsolicited_close_rx: Some(unsolicited_close_rx),
            shared,
            socket_closed: false,
            forward_noop: false,
            forward_done: false,
            forward_ack: false,
        })
    }

    /// Whether [`NetlinkPayload::Noop`] should be forwarded to the handler.
    pub fn set_forward_noop(&mut self, value: bool) {
        self.forward_noop = value;
    }

    /// Whether successful [`NetlinkPayload::Done`] messages should be
    /// forwarded to the handler.
    ///
    /// A `Done` message carries the result of a multipart dump. Messages with
    /// a nonzero code always report a failed dump and are therefore always
    /// forwarded, even when this option is disabled. Successful dumps,
    /// including zero-sized `Done` messages without a code, are only forwarded
    /// when this option is enabled.
    pub fn set_forward_done(&mut self, value: bool) {
        self.forward_done = value;
    }

    /// Whether acknowledgments should be forwarded to the handler.
    pub fn set_forward_ack(&mut self, value: bool) {
        self.forward_ack = value;
    }

    /// Get a reference to the underlying netlink socket.
    ///
    /// This can be used to configure the socket, for instance to bind it or
    /// join multicast groups, before spawning the [`Connection`] future.
    pub fn socket_ref(&self) -> &S {
        self.socket.get_ref()
    }

    /// Get a mutable reference to the underlying netlink socket.
    ///
    /// This can be used to configure the socket, for instance to bind it or
    /// join multicast groups, before spawning the [`Connection`] future.
    pub fn socket_mut(&mut self) -> &mut S {
        self.socket.get_mut()
    }

    /// Enable or disable `NETLINK_EXT_ACK` on the underlying socket.
    ///
    /// When enabled, the kernel appends extended ACK attributes to
    /// `NLMSG_ERROR` replies. `netlink-packet-core` parses them into
    /// [`netlink_packet_core::ErrorMessage::extended_ack`].
    pub fn set_ext_ack(&self, value: bool) -> io::Result<()> {
        self.socket_ref().socket_ref().set_ext_ack(value)
    }

    /// Return whether `NETLINK_EXT_ACK` is enabled on the underlying socket.
    pub fn get_ext_ack(&self) -> io::Result<bool> {
        self.socket_ref().socket_ref().get_ext_ack()
    }

    /// Enable or disable `NETLINK_CAP_ACK` on the underlying socket.
    ///
    /// When enabled, the kernel trims the echoed original request from
    /// `NLMSG_ERROR` replies, keeping only its netlink header.
    pub fn set_cap_ack(&self, value: bool) -> io::Result<()> {
        self.socket_ref().socket_ref().set_cap_ack(value)
    }

    /// Return whether `NETLINK_CAP_ACK` is enabled on the underlying socket.
    pub fn get_cap_ack(&self) -> io::Result<bool> {
        self.socket_ref().socket_ref().get_cap_ack()
    }

    /// Enable or disable `NETLINK_GET_STRICT_CHK` on the underlying socket.
    ///
    /// When enabled, the kernel rejects unsupported attributes of route
    /// requests instead of silently ignoring them. By default,
    /// `NETLINK_GET_STRICT_CHK` is not enabled.
    pub fn set_netlink_strict_chk(&self, value: bool) -> io::Result<()> {
        self.socket_ref().socket_ref().set_netlink_strict_chk(value)
    }

    pub(crate) fn poll_send_messages(
        &mut self,
        cx: &mut Context,
    ) -> Poll<Result<(), NetlinkProtoError>> {
        trace!("poll_send_messages called");
        if !self.protocol.outgoing_messages.is_empty() {
            trace!(
                "found outgoing message to send checking if socket is ready"
            );
            match Pin::new(&mut self.socket).poll_ready(cx) {
                Poll::Ready(Err(e)) => {
                    // Sink errors are usually not recoverable. The socket
                    // probably shut down.
                    warn!("netlink socket shut down: {e:?}");
                    self.socket_closed = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    trace!("poll is not ready, returning");
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) => {}
            }

            let (messages, addr) =
                self.protocol.outgoing_messages.pop_front().unwrap();
            for message in messages.into_vec() {
                trace!("queueing encoded outgoing message");
                self.socket.start_send_encoded(&message.buffer, addr);
            }
        }

        trace!("poll_send_messages done");
        let flush = self.poll_flush(cx);
        if flush.is_ready() && !self.protocol.outgoing_messages.is_empty() {
            // Only one queued request is sent per poll to bound the amount of
            // work done at once. Wake the task so the next request is sent
            // even if the socket stays idle.
            cx.waker().wake_by_ref();
        }
        flush
    }

    pub(crate) fn poll_flush(
        &mut self,
        cx: &mut Context,
    ) -> Poll<Result<(), NetlinkProtoError>> {
        trace!("poll_flush called");
        match Pin::new(&mut self.socket).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => {
                warn!("error flushing netlink socket: {e:?}");
                self.socket_closed = true;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Poll the socket for incoming messages.
    ///
    /// Returns the terminal error if the socket stream failed.
    pub(crate) fn poll_read_messages(
        &mut self,
        cx: &mut Context,
    ) -> Option<NetlinkProtoError> {
        trace!("poll_read_messages called");
        for _ in 0..MAX_MESSAGES_PER_POLL {
            trace!("polling socket");
            match Pin::new(&mut self.socket).poll_next(cx) {
                Poll::Ready(Some(Ok((message, addr)))) => {
                    trace!("read datagram from socket");
                    self.protocol.handle_message(message, addr);
                }
                Poll::Ready(Some(Err(e))) => {
                    warn!("netlink socket stream failed: {e:?}");
                    self.socket_closed = true;
                    return Some(e);
                }
                Poll::Ready(None) => {
                    warn!("netlink socket stream shut down");
                    self.socket_closed = true;
                    return None;
                }
                Poll::Pending => {
                    trace!("no datagram read from socket");
                    return None;
                }
            }
        }
        // A busy socket must leave time for requests and shutdown. We did
        // not reach Pending, so the socket may not wake us for the next batch.
        cx.waker().wake_by_ref();
        None
    }

    pub(crate) fn poll_requests(&mut self, cx: &mut Context) {
        trace!("poll_requests called");
        if let Some(mut stream) = self.requests_rx.as_mut() {
            loop {
                match Pin::new(&mut stream).poll_next(cx) {
                    Poll::Ready(Some(request)) => {
                        self.protocol.request(request)
                    }
                    Poll::Ready(None) => break,
                    Poll::Pending => return,
                }
            }
            let _ = self.requests_rx.take();
            trace!("no new requests to handle poll_requests done");
        }
    }

    pub(crate) fn poll_cancellations(&mut self, cx: &mut Context) {
        trace!("poll_cancellations called");
        if let Some(mut stream) = self.cancellations_rx.as_mut() {
            loop {
                match Pin::new(&mut stream).poll_next(cx) {
                    Poll::Ready(Some(token)) => self.protocol.cancel(token),
                    Poll::Ready(None) => break,
                    Poll::Pending => return,
                }
            }
            let _ = self.cancellations_rx.take();
            trace!("no new cancellations poll_cancellations done");
        }
    }

    pub(crate) fn poll_unsolicited_close(&mut self, cx: &mut Context) {
        let closed = match self.unsolicited_close_rx.as_mut() {
            Some(stream) => {
                matches!(Pin::new(stream).poll_next(cx), Poll::Ready(_))
            }
            None => false,
        };
        if closed {
            let _ = self.unsolicited_close_rx.take();
        }
    }

    pub(crate) fn forward_unsolicited_messages(&mut self) {
        if self.unsolicited_messages_tx.is_none() {
            while let Some((message, source)) =
                self.protocol.incoming_requests.pop_front()
            {
                warn!(
                    "ignoring unsolicited message {:?} from {:?}",
                    message, source
                );
            }
            return;
        }

        trace!("forward_unsolicited_messages called");
        let mut ready = false;

        let Connection {
            protocol,
            unsolicited_messages_tx,
            ..
        } = self;

        while let Some((message, source)) =
            protocol.incoming_requests.pop_front()
        {
            if unsolicited_messages_tx
                .as_mut()
                .unwrap()
                .unbounded_send(Ok((message, source)))
                .is_err()
            {
                // The channel is unbounded so the only error that can
                // occur is that the channel is closed because the
                // receiver was dropped
                warn!(
                    "failed to forward message to connection handle: channel closed"
                );
                ready = true;
                break;
            }
        }

        if ready
            || self
                .unsolicited_messages_tx
                .as_ref()
                .is_none_or(|x| x.is_closed())
        {
            // The channel is closed so we can drop the sender.
            let _ = self.unsolicited_messages_tx.take();
            // purge `protocol.incoming_requests`
            self.forward_unsolicited_messages();
        }

        trace!("forward_unsolicited_messages done");
    }

    pub(crate) fn forward_responses(&mut self) {
        trace!("forward_responses called");
        let protocol = &mut self.protocol;

        while let Some(response) = protocol.incoming_responses.pop_front() {
            let Response {
                message,
                done,
                metadata: tx,
            } = response;
            if done {
                use NetlinkPayload::*;
                match &message.payload {
                    Noop => {
                        if !self.forward_noop {
                            trace!("Not forwarding Noop message to the handle");
                            continue;
                        }
                    }
                    // Since `self.protocol` set the `done` flag here,
                    // we know it has already dropped the request and
                    // its associated metadata, ie the UnboundedSender
                    // used to forward messages back to the
                    // ConnectionHandle. By just continuing we're
                    // dropping the last instance of that sender,
                    // hence closing the channel and signaling the
                    // handle that no more messages are expected.
                    Done(done) => {
                        if !self.forward_done
                            && done.code.is_none_or(|code| code == 0)
                        {
                            trace!(
                                "Not forwarding successful Done message to the \
                                handle"
                            );
                            continue;
                        }
                    }
                    Overrun(_) => {
                        // Forward to the handle: the application must
                        // resync its state after message loss.
                    }
                    // We need to forward error messages and messages
                    // that are part of the netlink subprotocol,
                    // because only the user knows how they want to
                    // handle them.
                    Error(err_msg) => {
                        if err_msg.code == 0 && !self.forward_ack {
                            trace!("Not forwarding Ack message to the handle");
                            continue;
                        }
                    }
                    InnerMessage(_) => {}
                    _ => {}
                }
            }

            trace!("forwarding response to the handle");
            if tx.unbounded_send(Ok(message)).is_err() {
                // With an unboundedsender, an error can
                // only happen if the receiver is closed.
                warn!("failed to forward response back to the handle");
            }
        }
        trace!("forward_responses done");
    }

    pub(crate) fn should_shut_down(&self) -> bool {
        self.socket_closed
            || (!self.socket.has_pending_writes()
                && self.requests_rx.is_none()
                && self.protocol.is_idle()
                && (self.unsolicited_messages_tx.is_none()
                    || self.shared.shutdown_requested()))
    }
}

impl<T, S, C> Connection<T, S, C>
where
    T: Debug + NetlinkMessagePayload + NetlinkDeserializable,
{
    /// Record a terminal error and deliver it to every observer.
    fn terminate(&mut self, error: &NetlinkProtoError) {
        if let Some(requests_rx) = self.requests_rx.as_mut() {
            requests_rx.close();
        }
        if let Some(cancellations_rx) = self.cancellations_rx.as_mut() {
            cancellations_rx.close();
        }
        self.shared.set_closed(Some(error.duplicate()));
        self.protocol.fail_pending(|metadata| {
            let _ = metadata.unbounded_send(Err(error.duplicate()));
        });
        if let Some(tx) = self.unsolicited_messages_tx.take() {
            let _ = tx.unbounded_send(Err(error.duplicate()));
        }
    }
}

impl<T, S, C> Connection<T, S, C>
where
    T: Debug + NetlinkMessagePayload + NetlinkDeserializable + Unpin,
    S: AsyncSocket,
    C: NetlinkMessageCodec,
{
    pub(crate) fn from_socket(
        requests_rx: UnboundedReceiver<Request<T>>,
        cancellations_rx: UnboundedReceiver<RequestToken>,
        unsolicited_messages_tx: UnboundedSender<UnsolicitedItem<T>>,
        unsolicited_close_rx: UnboundedReceiver<()>,
        shared: Arc<Shared>,
        socket: S,
    ) -> Self {
        Connection {
            socket: NetlinkFramed::new(socket),
            protocol: Protocol::new(),
            requests_rx: Some(requests_rx),
            cancellations_rx: Some(cancellations_rx),
            unsolicited_messages_tx: Some(unsolicited_messages_tx),
            unsolicited_close_rx: Some(unsolicited_close_rx),
            shared,
            socket_closed: false,
            forward_noop: false,
            forward_done: false,
            forward_ack: false,
        }
    }
}

impl<T, S, C> Future for Connection<T, S, C>
where
    T: Debug + NetlinkMessagePayload + NetlinkDeserializable + Unpin,
    S: AsyncSocket,
    C: NetlinkMessageCodec,
{
    type Output = Result<(), NetlinkProtoError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        trace!("polling Connection");
        let pinned = self.get_mut();

        trace!("reading incoming messages");
        let read_error = pinned.poll_read_messages(cx);

        let channel_waker = pinned.shared.channel_waker(cx.waker());
        let mut channel_cx = Context::from_waker(&channel_waker);

        trace!("polling unsolicited stream state");
        pinned.poll_unsolicited_close(&mut channel_cx);

        trace!("forwarding unsolicited messages to the connection handle");
        pinned.forward_unsolicited_messages();

        trace!(
            "forwarding responses to previous requests to the connection handle"
        );
        pinned.forward_responses();

        trace!("handling requests");
        pinned.poll_requests(&mut channel_cx);
        pinned.poll_cancellations(&mut channel_cx);

        // Forward whatever was read before the failure, then stop. Requests
        // are polled first so that already-submitted ones are registered and
        // receive the terminal error below.
        if let Some(error) = read_error {
            pinned.terminate(&error);
            return Poll::Ready(Err(error));
        }

        trace!("sending messages");
        match pinned.poll_send_messages(cx) {
            Poll::Ready(Err(error)) => {
                pinned.terminate(&error);
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(())) | Poll::Pending => {}
        }

        trace!("done polling Connection");

        if pinned.should_shut_down() {
            let _ = pinned.unsolicited_messages_tx.take();
            pinned.shared.set_closed(None);
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl<T, S, C> Drop for Connection<T, S, C>
where
    T: Debug + NetlinkMessagePayload + NetlinkDeserializable,
{
    fn drop(&mut self) {
        // If the future is dropped before completing (for instance because
        // the task was aborted), fail every stream that is still waiting for a
        // response instead of closing those streams without an error.
        if let Some(mut rx) = self.requests_rx.take() {
            rx.close();
            while let Ok(request) = rx.try_recv() {
                let _ = request
                    .metadata
                    .unbounded_send(Err(NetlinkProtoError::ConnectionClosed));
            }
        }
        self.terminate(&NetlinkProtoError::ConnectionClosed);
    }
}

#[cfg(all(test, feature = "tokio_socket"))]
mod tests {
    use std::{
        collections::VecDeque,
        fmt::Debug,
        future::Future,
        io,
        pin::Pin,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
    };

    use futures_util::{Stream, StreamExt};
    use netlink_packet_core::{
        DecodeError, DoneMessage, EmitWriter, Emitable, EncodeError,
        EncodeErrorKind, NLM_F_ACK, NLM_F_REQUEST, NetlinkDeserializable,
        NetlinkHeader, NetlinkMessage, NetlinkMessagePayload, NetlinkPayload,
    };
    use netlink_sys::Socket;
    use tokio::time;

    use crate::{
        NetlinkMessageCodec, NetlinkProtoError, from_socket_with_codec,
        new_connection,
        sys::{AsyncSocket, SocketAddr, TokioSocket},
    };

    const NETLINK_ROUTE: i32 = libc::NETLINK_ROUTE;

    #[derive(Debug)]
    struct Fake;

    impl Emitable for Fake {
        fn emit_value(
            &self,
            _out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            Ok(())
        }
    }

    impl NetlinkMessagePayload for Fake {
        fn message_type(&self) -> u16 {
            1
        }
    }

    impl NetlinkDeserializable for Fake {
        fn deserialize(
            _header: &NetlinkHeader,
            _payload: &[u8],
        ) -> Result<Self, DecodeError> {
            Ok(Fake)
        }
    }

    fn request() -> NetlinkMessage<Fake> {
        let mut message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(Fake),
        );
        message.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        message
    }

    fn done_message(done: DoneMessage) -> NetlinkMessage<Fake> {
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(done),
        )
    }

    fn done(code: i32) -> NetlinkMessage<Fake> {
        done_message(DoneMessage::new(code))
    }

    fn forward_final_response(
        response: NetlinkMessage<Fake>,
        forward_done: bool,
    ) -> Option<NetlinkMessage<Fake>> {
        let (mut conn, _handle, _messages) =
            new_connection::<Fake>(NETLINK_ROUTE).unwrap();
        conn.set_forward_done(forward_done);

        let (tx, mut rx) = futures_channel::mpsc::unbounded();
        conn.protocol.incoming_responses.push_back(crate::Response {
            done: true,
            message: response,
            metadata: tx,
        });
        conn.forward_responses();
        rx.try_recv().ok().map(|item| item.unwrap())
    }

    /// A codec that fails to encode any message.
    struct FailingCodec;

    impl NetlinkMessageCodec for FailingCodec {
        fn decode<T>(
            _src: &[u8],
        ) -> Result<Option<(NetlinkMessage<T>, usize)>, DecodeError>
        where
            T: NetlinkDeserializable + Debug,
        {
            Ok(None)
        }

        fn encode<T>(
            _message: &NetlinkMessage<T>,
            _buffer: &mut Vec<u8>,
        ) -> Result<(), EncodeError>
        where
            T: NetlinkMessagePayload + Debug,
        {
            Err(EncodeError::new(EncodeErrorKind::Bug, "encode failure"))
        }
    }

    /// Which operation of [`FailingSocket`] fails.
    #[derive(Clone, Copy)]
    enum Failure {
        Send,
        Receive,
    }

    /// A socket that fails on send or receive.
    struct FailingSocket {
        inner: TokioSocket,
        failure: Failure,
    }

    impl FailingSocket {
        fn new(protocol: i32, failure: Failure) -> Self {
            Self {
                inner: TokioSocket::new(protocol).unwrap(),
                failure,
            }
        }
    }

    impl AsyncSocket for FailingSocket {
        fn socket_ref(&self) -> &Socket {
            self.inner.socket_ref()
        }

        fn from_socket(socket: Socket) -> io::Result<Self> {
            Ok(Self {
                inner: TokioSocket::from_socket(socket)?,
                failure: Failure::Send,
            })
        }

        fn poll_send(
            &self,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.inner.poll_send(cx, buf)
        }

        fn poll_send_to(
            &self,
            _cx: &mut Context<'_>,
            _buf: &[u8],
            _addr: &SocketAddr,
        ) -> Poll<io::Result<usize>> {
            match self.failure {
                Failure::Send => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "socket send failure",
                ))),
                Failure::Receive => Poll::Pending,
            }
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_recv_from(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut [u8],
        ) -> Poll<io::Result<(usize, SocketAddr)>> {
            match self.failure {
                Failure::Receive => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "socket receive failure",
                ))),
                Failure::Send => Poll::Pending,
            }
        }

        fn poll_recv_from_full(
            &self,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
            Poll::Pending
        }
    }

    /// A socket that stays pending once its queued datagrams are exhausted.
    struct PendingSocket {
        inner: Socket,
        sent: Arc<AtomicUsize>,
        writable: AtomicBool,
        incoming: Mutex<VecDeque<Vec<u8>>>,
    }

    impl PendingSocket {
        fn new(protocol: i32) -> io::Result<Self> {
            Self::from_socket(Socket::new(protocol)?)
        }

        fn new_blocked(protocol: i32) -> io::Result<Self> {
            Ok(Self {
                writable: AtomicBool::new(false),
                ..Self::new(protocol)?
            })
        }

        fn set_writable(&self) {
            self.writable.store(true, Ordering::SeqCst);
        }

        fn sent(&self) -> usize {
            self.sent.load(Ordering::SeqCst)
        }
    }

    impl AsyncSocket for PendingSocket {
        fn socket_ref(&self) -> &Socket {
            &self.inner
        }

        fn from_socket(socket: Socket) -> io::Result<Self> {
            Ok(Self {
                inner: socket,
                sent: Arc::new(AtomicUsize::new(0)),
                writable: AtomicBool::new(true),
                incoming: Mutex::default(),
            })
        }

        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.sent.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_send_to(
            &self,
            _cx: &mut Context<'_>,
            buf: &[u8],
            _addr: &SocketAddr,
        ) -> Poll<io::Result<usize>> {
            if !self.writable.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            self.sent.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_recv_from(
            &self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<(usize, SocketAddr)>> {
            let Some(datagram) = self.incoming.lock().unwrap().pop_front()
            else {
                return Poll::Pending;
            };
            buf[..datagram.len()].copy_from_slice(&datagram);
            Poll::Ready(Ok((datagram.len(), SocketAddr::new(0, 0))))
        }

        fn poll_recv_from_full(
            &self,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
            Poll::Pending
        }
    }

    fn poll_once(
        conn: &mut crate::Connection<Fake, PendingSocket, crate::NetlinkCodec>,
    ) -> Poll<Result<(), NetlinkProtoError>> {
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        Pin::new(conn).poll(&mut cx)
    }

    struct CountingWaker(Arc<AtomicUsize>);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct NotifyOnWake {
        handle: crate::ConnectionHandle<Fake>,
        notify_result: Arc<Mutex<Option<Result<(), NetlinkProtoError>>>>,
    }

    impl Wake for NotifyOnWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let mut notify_result = self.notify_result.lock().unwrap();
            if notify_result.is_none() {
                *notify_result =
                    Some(self.handle.notify(request(), SocketAddr::new(0, 0)));
            }
        }
    }

    #[test]
    fn terminal_error_is_published_before_response_stream_wakes() {
        let (mut conn, handle, _messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );
        let mut response =
            handle.request(request(), SocketAddr::new(0, 0)).unwrap();
        assert!(poll_once(&mut conn).is_pending());

        let notify_result = Arc::new(Mutex::new(None));
        let waker = Waker::from(Arc::new(NotifyOnWake {
            handle: handle.clone(),
            notify_result: notify_result.clone(),
        }));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut response).poll_next(&mut cx).is_pending());

        let error = NetlinkProtoError::SocketIo(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "test",
        ));
        conn.terminate(&error);

        let result = notify_result
            .lock()
            .unwrap()
            .take()
            .expect("the terminal error should wake the response stream");
        assert!(
            matches!(result, Err(NetlinkProtoError::SocketIo(_))),
            "notify raced termination and returned: {result:?}"
        );
    }

    #[tokio::test]
    async fn connection_is_closed() {
        let (conn, _, _) = new_connection::<Fake>(NETLINK_ROUTE).unwrap();
        let join_handle = tokio::spawn(conn);
        time::sleep(time::Duration::from_millis(200)).await;
        assert!(join_handle.is_finished());
    }

    #[test]
    fn closing_unsolicited_stream_wakes_parked_connection() {
        let (mut conn, handle, mut messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );
        drop(handle);

        let wake_count = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(CountingWaker(wake_count.clone())));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());

        messages.close();

        assert!(
            wake_count.load(Ordering::SeqCst) > 0,
            "closing the unsolicited stream must wake the connection"
        );
        assert!(matches!(
            Pin::new(&mut conn).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn dropping_unsolicited_stream_wakes_parked_connection() {
        let (mut conn, handle, messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );
        drop(handle);

        let wake_count = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(CountingWaker(wake_count.clone())));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());

        drop(messages);

        assert!(
            wake_count.load(Ordering::SeqCst) > 0,
            "dropping the unsolicited stream must wake the connection"
        );
        assert!(matches!(
            Pin::new(&mut conn).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn explicit_shutdown_terminates_connection_with_live_unsolicited_stream() {
        let (mut conn, handle, mut messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );

        let wake_count = Arc::new(AtomicUsize::new(0));
        let task = Arc::new(CountingWaker(wake_count.clone()));
        let weak_task = Arc::downgrade(&task);
        let waker = Waker::from(task);
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());

        let other_handle = handle.clone();
        let mut closed = handle.shutdown();
        assert!(
            wake_count.load(Ordering::SeqCst) > 0,
            "shutdown must wake the parked connection"
        );
        let request_error = other_handle
            .notify(request(), SocketAddr::new(0, 0))
            .unwrap_err();
        assert!(matches!(request_error, NetlinkProtoError::ConnectionClosed));

        // Keep the handles alive so that only `shutdown()` can terminate the
        // connection.
        assert!(matches!(
            Pin::new(&mut conn).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
        drop(conn);

        assert!(matches!(
            Pin::new(&mut messages).poll_next(&mut cx),
            Poll::Ready(None)
        ));
        assert!(matches!(
            Pin::new(&mut closed).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
        drop(waker);
        assert!(
            weak_task.upgrade().is_none(),
            "live handles and streams must not retain the connection task"
        );
    }

    #[test]
    fn busy_socket_yields_and_allows_shutdown() {
        const BACKLOG: usize = 1024;
        let mut datagram = Vec::new();
        crate::NetlinkCodec::encode(&done(0), &mut datagram).unwrap();
        // Exercise both unsolicited messages and datagrams the codec skips.
        for data in [datagram, Vec::new()] {
            let expect_message = !data.is_empty();
            let mut socket = PendingSocket::new(NETLINK_ROUTE).unwrap();
            socket.incoming = Mutex::new(vec![data; BACKLOG].into());
            let (mut conn, handle, mut messages) =
                crate::from_socket::<Fake, _>(socket);
            let wake_count = Arc::new(AtomicUsize::new(0));
            let waker =
                Waker::from(Arc::new(CountingWaker(wake_count.clone())));
            let mut cx = Context::from_waker(&waker);

            assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());
            assert!(wake_count.load(Ordering::SeqCst) > 0);
            if expect_message {
                assert!(matches!(
                    Pin::new(&mut messages).poll_next(&mut cx),
                    Poll::Ready(Some(Ok(_)))
                ));
            }

            handle.notify(request(), SocketAddr::new(0, 0)).unwrap();
            handle.shutdown();
            assert!(matches!(
                Pin::new(&mut conn).poll(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(conn.socket_ref().sent(), 1);
            let remaining = conn.socket_ref().incoming.lock().unwrap().len();
            assert!((1..BACKLOG).contains(&remaining));
        }
    }

    #[test]
    fn pending_send_blocks_clean_shutdown_until_flushed() {
        let (mut conn, handle, messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new_blocked(NETLINK_ROUTE).unwrap(),
            );
        handle.notify(request(), SocketAddr::new(0, 0)).unwrap();
        drop(handle);
        drop(messages);

        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());
        assert_eq!(conn.socket_ref().sent(), 0);

        conn.socket_ref().set_writable();
        assert!(matches!(
            Pin::new(&mut conn).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(conn.socket_ref().sent(), 1);
    }

    #[test]
    fn explicit_shutdown_waits_for_pending_writes() {
        let (mut conn, handle, mut messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new_blocked(NETLINK_ROUTE).unwrap(),
            );
        handle.notify(request(), SocketAddr::new(0, 0)).unwrap();
        let mut closed = handle.shutdown();

        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());
        assert_eq!(conn.socket_ref().sent(), 0);
        assert!(Pin::new(&mut closed).poll(&mut cx).is_pending());

        conn.socket_ref().set_writable();
        assert!(matches!(
            Pin::new(&mut conn).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(conn.socket_ref().sent(), 1);
        assert!(matches!(
            Pin::new(&mut messages).poll_next(&mut cx),
            Poll::Ready(None)
        ));
        assert!(matches!(
            Pin::new(&mut closed).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[tokio::test]
    async fn configures_socket_options() {
        let (conn, _, _) = new_connection::<Fake>(NETLINK_ROUTE).unwrap();

        conn.set_ext_ack(true).unwrap();
        assert!(conn.get_ext_ack().unwrap());
        conn.set_ext_ack(false).unwrap();
        assert!(!conn.get_ext_ack().unwrap());

        conn.set_cap_ack(true).unwrap();
        assert!(conn.get_cap_ack().unwrap());
        conn.set_cap_ack(false).unwrap();
        assert!(!conn.get_cap_ack().unwrap());

        conn.set_netlink_strict_chk(true).unwrap();
    }

    #[tokio::test]
    async fn encode_error_is_returned_by_request() {
        let (conn, handle, _messages) =
            from_socket_with_codec::<Fake, TokioSocket, FailingCodec>(
                TokioSocket::new(NETLINK_ROUTE).unwrap(),
            );
        let _join = tokio::spawn(conn);

        let error = handle
            .request(request(), SocketAddr::new(0, 0))
            .err()
            .unwrap();
        assert!(matches!(error, NetlinkProtoError::Encode(_)));

        // An invalid message must not tear down the connection.
        assert!(
            time::timeout(time::Duration::from_millis(100), handle.closed())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn socket_error_is_reported_through_closed() {
        let (conn, handle, _messages) =
            from_socket_with_codec::<Fake, FailingSocket, crate::NetlinkCodec>(
                FailingSocket::new(NETLINK_ROUTE, Failure::Send),
            );
        let _join = tokio::spawn(conn);

        let mut stream =
            handle.request(request(), SocketAddr::new(0, 0)).unwrap();
        let item = stream.next().await;
        assert!(
            matches!(item, Some(Err(NetlinkProtoError::SocketIo(_)))),
            "unexpected stream item: {item:?}"
        );
        assert!(stream.next().await.is_none());

        let error = handle.closed().await.unwrap_err();
        assert!(
            matches!(error.as_ref(), NetlinkProtoError::SocketIo(_)),
            "unexpected terminal error: {error:?}"
        );

        // A later request reports the actual cause instead of a generic
        // `ConnectionClosed`.
        let error = handle
            .request(request(), SocketAddr::new(0, 0))
            .err()
            .unwrap();
        assert!(
            matches!(error, NetlinkProtoError::SocketIo(_)),
            "unexpected request error: {error:?}"
        );
    }

    #[tokio::test]
    async fn read_error_is_reported_to_multicast_and_closed() {
        let (conn, handle, mut messages) =
            from_socket_with_codec::<Fake, FailingSocket, crate::NetlinkCodec>(
                FailingSocket::new(NETLINK_ROUTE, Failure::Receive),
            );
        let _join = tokio::spawn(conn);

        assert!(matches!(
            messages.next().await,
            Some(Err(NetlinkProtoError::SocketIo(_)))
        ));
        assert!(messages.next().await.is_none());

        let error = handle.closed().await.unwrap_err();
        assert!(
            matches!(error.as_ref(), NetlinkProtoError::SocketIo(_)),
            "unexpected terminal error: {error:?}"
        );
    }

    #[test]
    fn dropping_response_stream_cancels_pending_request() {
        let (mut conn, handle, _messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );

        let response =
            handle.request(request(), SocketAddr::new(0, 0)).unwrap();
        let _ = poll_once(&mut conn);
        assert_eq!(conn.protocol.pending_request_count(), 1);

        drop(response);
        let _ = poll_once(&mut conn);
        assert_eq!(conn.protocol.pending_request_count(), 0);

        // A reply that arrives after cancellation can no longer be matched to
        // the dropped stream and is forwarded as an unsolicited message.
        let mut reply = request();
        reply.header.sequence_number = 1;
        conn.protocol.handle_message(reply, SocketAddr::new(0, 0));
        assert!(conn.protocol.incoming_responses.is_empty());
        assert_eq!(conn.protocol.incoming_requests.len(), 1);
    }

    #[test]
    fn dropping_handles_keeps_pending_response_stream_alive() {
        let (mut conn, handle, messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );

        let response =
            handle.request(request(), SocketAddr::new(0, 0)).unwrap();
        assert!(poll_once(&mut conn).is_pending());
        assert_eq!(conn.protocol.pending_request_count(), 1);

        drop(handle);
        drop(messages);
        assert!(poll_once(&mut conn).is_pending());
        assert_eq!(conn.protocol.pending_request_count(), 1);

        drop(response);
        let _ = poll_once(&mut conn);
        assert_eq!(conn.protocol.pending_request_count(), 0);
    }

    #[test]
    fn explicit_shutdown_waits_for_pending_request() {
        let (mut conn, handle, _messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );

        let response =
            handle.request(request(), SocketAddr::new(0, 0)).unwrap();
        assert!(poll_once(&mut conn).is_pending());
        assert_eq!(conn.protocol.pending_request_count(), 1);

        let mut closed = handle.shutdown();
        let wake_count = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(CountingWaker(wake_count.clone())));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());
        assert_eq!(conn.protocol.pending_request_count(), 1);
        assert!(Pin::new(&mut closed).poll(&mut cx).is_pending());

        drop(response);
        assert!(wake_count.load(Ordering::SeqCst) > 0);
        assert!(matches!(poll_once(&mut conn), Poll::Ready(Ok(()))));

        assert!(matches!(
            Pin::new(&mut closed).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn queued_requests_are_woken_and_sent() {
        let (mut conn, handle, _messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );

        handle.notify(request(), SocketAddr::new(0, 0)).unwrap();
        handle.notify(request(), SocketAddr::new(0, 0)).unwrap();

        let wake_count = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(CountingWaker(wake_count.clone())));
        let mut cx = Context::from_waker(&waker);

        assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());
        assert_eq!(conn.socket_ref().sent(), 1);
        assert!(wake_count.load(Ordering::SeqCst) > 0);

        assert!(Pin::new(&mut conn).poll(&mut cx).is_pending());
        assert_eq!(conn.socket_ref().sent(), 2);
    }

    #[tokio::test]
    async fn dropping_connection_fails_pending_response_streams() {
        let (mut conn, handle, _messages) =
            from_socket_with_codec::<Fake, PendingSocket, crate::NetlinkCodec>(
                PendingSocket::new(NETLINK_ROUTE).unwrap(),
            );

        let mut response =
            handle.request(request(), SocketAddr::new(0, 0)).unwrap();
        assert!(poll_once(&mut conn).is_pending());

        drop(conn);

        assert!(matches!(
            response.next().await,
            Some(Err(NetlinkProtoError::ConnectionClosed))
        ));
        assert!(response.next().await.is_none());
    }

    #[tokio::test]
    async fn dropping_connection_reports_connection_closed() {
        let (conn, handle, mut messages) =
            new_connection::<Fake>(NETLINK_ROUTE).unwrap();

        drop(conn);

        assert!(matches!(
            messages.next().await,
            Some(Err(NetlinkProtoError::ConnectionClosed))
        ));
        assert!(messages.next().await.is_none());

        let error = handle.closed().await.unwrap_err();
        assert!(matches!(
            error.as_ref(),
            NetlinkProtoError::ConnectionClosed
        ));
    }

    #[tokio::test]
    async fn failed_done_is_forwarded_by_default() {
        let message =
            forward_final_response(done(-libc::EINVAL), false).unwrap();
        assert!(matches!(
            message.payload,
            NetlinkPayload::Done(DoneMessage { code, .. })
                if code == Some(-libc::EINVAL)
        ));
    }

    #[tokio::test]
    async fn successful_done_is_not_forwarded_by_default() {
        assert!(forward_final_response(done(0), false).is_none());
    }

    #[tokio::test]
    async fn successful_done_is_forwarded_when_enabled() {
        let message = forward_final_response(done(0), true).unwrap();
        assert!(matches!(
            message.payload,
            NetlinkPayload::Done(DoneMessage { code, .. })
                if code == Some(0)
        ));
    }

    #[tokio::test]
    async fn done_without_code_is_not_forwarded_by_default() {
        assert!(
            forward_final_response(done_message(DoneMessage::empty()), false)
                .is_none()
        );
    }

    #[tokio::test]
    async fn done_without_code_is_forwarded_when_enabled() {
        let message =
            forward_final_response(done_message(DoneMessage::empty()), true)
                .unwrap();
        assert!(matches!(
            message.payload,
            NetlinkPayload::Done(DoneMessage { code: None, .. })
        ));
    }
}
