// SPDX-License-Identifier: MIT

use std::{
    fmt::Debug,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
};

use futures_channel::mpsc::{UnboundedSender, unbounded};
use log::trace;
use netlink_packet_core::{
    EncodeError, NLM_F_ACK, NLM_F_ECHO, NLM_F_REQUEST, NetlinkMessage,
    NetlinkMessagePayload,
};

use crate::{
    NetlinkMessageCodec, NetlinkResponseStream, Request, RequestToken,
    errors::NetlinkProtoError,
    protocol::OutgoingMessage,
    shutdown::{Closed, Shared},
    sys::SocketAddr,
};

/// Describe whether the response of a message sent through
/// [`ConnectionHandle::request_batch_with_expectation`] should be delivered
/// through the returned stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplyExpectation {
    /// Wait for the response of the message.
    Expected,
    /// Do not wait for a response. Any reply from the destination, including
    /// error messages, is forwarded to the unsolicited messages stream
    /// instead of the stream returned by the request.
    NotExpected,
}

/// A future returned by [`ConnectionHandle::closed`].
///
/// It resolves to the error that caused the connection to stop, or `Ok(())`
/// if the connection shut down cleanly.
#[derive(Debug)]
pub struct ConnectionClosedFuture {
    closed: Closed,
}

impl ConnectionClosedFuture {
    fn new(shared: Arc<Shared>) -> Self {
        Self {
            closed: Closed::new(shared),
        }
    }
}

impl Future for ConnectionClosedFuture {
    type Output = Result<(), Arc<NetlinkProtoError>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.get_mut().closed).poll(cx)
    }
}

/// A handle used to send requests over a fallible netlink connection.
#[derive(Debug)]
pub struct ConnectionHandle<T>
where
    T: Debug + NetlinkMessagePayload,
{
    requests_tx: UnboundedSender<Request<T>>,
    shared: Arc<Shared>,
    sequence: Arc<AtomicU32>,
    cancellations_tx: UnboundedSender<RequestToken>,
    encode: fn(&NetlinkMessage<T>, &mut Vec<u8>) -> Result<(), EncodeError>,
}

impl<T> Clone for ConnectionHandle<T>
where
    T: Debug + NetlinkMessagePayload,
{
    fn clone(&self) -> Self {
        Self {
            requests_tx: self.requests_tx.clone(),
            shared: self.shared.clone(),
            sequence: self.sequence.clone(),
            cancellations_tx: self.cancellations_tx.clone(),
            encode: self.encode,
        }
    }
}

fn encode_with<T, C>(
    message: &NetlinkMessage<T>,
    buffer: &mut Vec<u8>,
) -> Result<(), EncodeError>
where
    T: Debug + NetlinkMessagePayload,
    C: NetlinkMessageCodec,
{
    C::encode(message, buffer)
}

fn next_sequence(sequence: &AtomicU32) -> u32 {
    loop {
        let current = sequence.load(Ordering::Relaxed);
        let next = match current {
            0 | u32::MAX => 1,
            _ => current + 1,
        };
        if sequence
            .compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok()
            && current != 0
        {
            return current;
        }
    }
}

impl<T> ConnectionHandle<T>
where
    T: Debug + NetlinkMessagePayload,
{
    pub(crate) fn new<C>(
        requests_tx: UnboundedSender<Request<T>>,
        cancellations_tx: UnboundedSender<RequestToken>,
        shared: Arc<Shared>,
        sequence: Arc<AtomicU32>,
    ) -> Self
    where
        C: NetlinkMessageCodec,
    {
        ConnectionHandle {
            requests_tx,
            shared,
            sequence,
            cancellations_tx,
            encode: encode_with::<T, C>,
        }
    }

    /// A future that completes once the connection has terminated.
    ///
    /// It resolves to the error that caused the connection to stop, or
    /// `Ok(())` if the connection shut down cleanly.
    #[must_use = "futures do nothing unless polled"]
    pub fn closed(&self) -> ConnectionClosedFuture {
        ConnectionClosedFuture::new(self.shared.clone())
    }

    /// Prevent new requests and gracefully shut down the connection.
    ///
    /// This affects every clone of the handle. Requests already accepted are
    /// still sent, and shutdown waits for pending writes and responses to
    /// finish. Dropping or closing an unanswered response stream cancels it
    /// and allows shutdown to continue. Dropping the returned future does not
    /// cancel the shutdown, so the returned future only needs to be awaited to
    /// know when the connection has terminated.
    ///
    /// The unsolicited message stream remains available until the connection
    /// has finished shutting down. It can then be drained to its end without
    /// having to close or drop it first. Replies to messages that do not
    /// expect a response, such as those sent with
    /// [`ConnectionHandle::notify`], are forwarded to that stream only if they
    /// arrive before the shutdown finishes; later replies are discarded.
    ///
    /// See [Closing a connection](crate#closing-a-connection) for the other
    /// ways a connection terminates.
    pub fn shutdown(&self) -> ConnectionClosedFuture {
        self.requests_tx.close_channel();
        self.shared.request_shutdown();
        self.closed()
    }

    /// Send a new request and get the response as a stream of messages. Note
    /// that some messages are not part of the response stream:
    ///
    /// - **acknowledgments**: when an acknowledgment is received, the stream is
    ///   closed
    /// - **end of dump messages**: similarly, upon receiving a successful "end
    ///   of dump" message, the stream is closed. An end-of-dump message
    ///   reporting a dump failure is forwarded as the final item so that a
    ///   truncated dump is not mistaken for a complete one.
    ///
    /// A response is expected for the request when the `NLM_F_REQUEST`,
    /// `NLM_F_ACK` or `NLM_F_ECHO` flag is set, like other netlink users such
    /// as `iproute2`. If the destination never sends a reply, the returned
    /// stream never closes unless it is dropped or closed. Dropping or closing
    /// the stream stops the connection from tracking the pending request; the
    /// request itself is still sent if it has not been sent yet. Use
    /// [`ConnectionHandle::request_batch_with_expectation`] to explicitly
    /// describe whether a response is expected for each message.
    ///
    /// Each stream item is a `Result`: response messages are `Ok`, and if the
    /// connection dies before the response is complete, the terminal error is
    /// delivered as the final `Err` item.
    pub fn request(
        &self,
        message: NetlinkMessage<T>,
        destination: SocketAddr,
    ) -> Result<NetlinkResponseStream<T>, NetlinkProtoError> {
        self.request_batch([message], destination)
    }

    /// Send a multiple messages as a _single_ request and get the response as
    /// a stream of messages.
    ///
    /// A response is expected for every message having the `NLM_F_REQUEST`,
    /// `NLM_F_ACK` or `NLM_F_ECHO` flag set, and the stream is only closed
    /// when every such message received a response. Some requests are however
    /// never answered by the kernel even though `NLM_F_REQUEST` is set (for
    /// instance the NfNetlink `BATCH_BEGIN` and `BATCH_END` messages on
    /// kernels older than 6.10): use
    /// [`ConnectionHandle::request_batch_with_expectation`] for these.
    ///
    /// Dropping or closing the returned stream stops the connection from
    /// tracking the pending request, as described for
    /// [`NetlinkResponseStream`].
    ///
    /// This method can be used to send NfNetlink messages in batches.
    pub fn request_batch<I>(
        &self,
        messages: I,
        destination: SocketAddr,
    ) -> Result<NetlinkResponseStream<T>, NetlinkProtoError>
    where
        I: IntoIterator<Item = NetlinkMessage<T>>,
    {
        let messages = messages.into_iter().map(|message| {
            let expects_response = message.header.flags
                & (NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO)
                != 0;
            (message, expects_response)
        });
        let (request, response) = self.encode_request(messages, destination)?;
        self.send_request(request)?;
        Ok(response)
    }

    /// Send multiple messages as a _single_ request and get the response as a
    /// stream of messages, explicitly describing whether a response is
    /// expected for each message instead of deriving it from the message
    /// flags.
    ///
    /// The returned stream is closed once every message marked as
    /// [`ReplyExpectation::Expected`] has been fully processed.
    ///
    /// Messages marked as [`ReplyExpectation::NotExpected`] are not tracked
    /// as pending requests: any reply from the destination for these messages,
    /// including error messages, is forwarded to the unsolicited messages
    /// stream instead.
    ///
    /// This is useful to send requests that may never be answered by the
    /// destination, such as the NfNetlink `BATCH_BEGIN` and `BATCH_END`
    /// messages on kernels older than 6.10, while still expecting responses
    /// for the other messages of the batch.
    ///
    /// Dropping or closing the returned stream stops the connection from
    /// tracking the pending request, as described for
    /// [`NetlinkResponseStream`].
    pub fn request_batch_with_expectation<I>(
        &self,
        messages: I,
        destination: SocketAddr,
    ) -> Result<NetlinkResponseStream<T>, NetlinkProtoError>
    where
        I: IntoIterator<Item = (NetlinkMessage<T>, ReplyExpectation)>,
    {
        let messages = messages.into_iter().map(|(message, expectation)| {
            (message, matches!(expectation, ReplyExpectation::Expected))
        });
        let (request, response) = self.encode_request(messages, destination)?;
        self.send_request(request)?;
        Ok(response)
    }

    /// Send a message without expecting any response from the destination.
    ///
    /// Unlike [`ConnectionHandle::request`], the message is not tracked as a
    /// pending request. This is safe to use for messages that are not
    /// guaranteed to be answered even though `NLM_F_REQUEST` is set, for
    /// instance when `NLM_F_ACK` is not set. Any reply from the destination,
    /// including error messages, is forwarded to the unsolicited messages
    /// stream.
    pub fn notify(
        &self,
        message: NetlinkMessage<T>,
        destination: SocketAddr,
    ) -> Result<(), NetlinkProtoError> {
        let (request, _response) =
            self.encode_request([(message, false)], destination)?;
        self.send_request(request)
    }

    /// Assign a sequence number to every message, encode them, and build the
    /// request that will be handed to the connection.
    ///
    /// Encoding happens here so that an invalid message is reported to the
    /// caller instead of tearing down the connection.
    fn encode_request<I>(
        &self,
        messages: I,
        destination: SocketAddr,
    ) -> Result<(Request<T>, NetlinkResponseStream<T>), NetlinkProtoError>
    where
        I: IntoIterator<Item = (NetlinkMessage<T>, bool)>,
    {
        if let Some(error) = self.shared.terminal_error() {
            return Err(error);
        }
        // `send_request` would also fail, but checking here avoids consuming
        // sequence numbers and encoding messages after `shutdown()`.
        if self.requests_tx.is_closed() {
            return Err(NetlinkProtoError::ConnectionClosed);
        }
        let (metadata, response) =
            unbounded::<Result<NetlinkMessage<T>, NetlinkProtoError>>();
        let mut outgoing = Vec::new();
        for (mut message, expects_response) in messages {
            let sequence_number = next_sequence(&self.sequence);
            message.header.sequence_number = sequence_number;
            let expecting_ack = message.header.flags & NLM_F_ACK == NLM_F_ACK;
            let mut buffer = Vec::new();
            (self.encode)(&message, &mut buffer)?;
            outgoing.push(OutgoingMessage {
                buffer,
                sequence_number,
                expecting_ack,
                expects_response,
            });
        }
        let token = RequestToken::new();
        let request = Request {
            metadata,
            messages: outgoing.into_boxed_slice(),
            destination,
            token: token.clone(),
        };
        Ok((
            request,
            NetlinkResponseStream::new(
                response,
                token,
                self.cancellations_tx.clone(),
            ),
        ))
    }

    fn send_request(
        &self,
        request: Request<T>,
    ) -> Result<(), NetlinkProtoError> {
        trace!("handle: forwarding new request to connection");
        // If the connection already recorded why it stopped, report that
        // cause instead of a generic `ConnectionClosed`.
        if let Some(error) = self.shared.terminal_error() {
            return Err(error);
        }
        // The channel is unbounded, so the only reason for sending to fail
        // is that the `Connection` was shut down and the receiver was
        // dropped.
        UnboundedSender::unbounded_send(&self.requests_tx, request).map_err(
            |_| {
                self.shared
                    .terminal_error()
                    .unwrap_or(NetlinkProtoError::ConnectionClosed)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fmt::Debug,
        sync::{Arc, atomic::AtomicU32},
    };

    use futures_channel::mpsc::unbounded;
    use netlink_packet_core::{
        DecodeError, EmitWriter, Emitable, EncodeError, NLM_F_ACK,
        NLM_F_REQUEST, NetlinkDeserializable, NetlinkHeader, NetlinkMessage,
        NetlinkMessagePayload, NetlinkPayload,
    };

    use super::{ConnectionHandle, next_sequence};
    use crate::{
        NetlinkMessageCodec, Request, RequestToken, new_sequence,
        shutdown::Shared, sys::SocketAddr,
    };

    #[derive(Debug)]
    struct Fake;

    impl Emitable for Fake {
        fn emit_value(
            &self,
            out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            out.extend_from_slice(b"abc");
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

    struct NoopCodec;

    impl NetlinkMessageCodec for NoopCodec {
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
            Ok(())
        }
    }

    #[test]
    fn sequence_wraps_from_max_to_one() {
        let sequence = AtomicU32::new(u32::MAX);
        assert_eq!(next_sequence(&sequence), u32::MAX);
        assert_eq!(next_sequence(&sequence), 1);
        assert_eq!(next_sequence(&sequence), 2);
    }

    #[test]
    fn first_request_uses_non_zero_sequence_number() {
        let (tx, mut rx) = unbounded::<Request<Fake>>();
        let (cancellations_tx, _) = unbounded::<RequestToken>();
        let handle = ConnectionHandle::<Fake>::new::<NoopCodec>(
            tx,
            cancellations_tx,
            Arc::new(Shared::new()),
            new_sequence(),
        );

        let mut message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(Fake),
        );
        message.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let _ = handle.request(message, SocketAddr::new(0, 0)).unwrap();
        let request = rx.try_recv().unwrap();
        assert_eq!(request.messages[0].sequence_number, 1);
    }

    fn assert_send<T: Send>() {}

    #[test]
    fn closed_future_is_send_and_does_not_borrow_the_handle() {
        assert_send::<crate::ConnectionClosedFuture>();

        let (tx, _rx) = unbounded::<Request<Fake>>();
        let (cancellations_tx, _) = unbounded::<RequestToken>();
        let handle = ConnectionHandle::<Fake>::new::<NoopCodec>(
            tx,
            cancellations_tx,
            Arc::new(Shared::new()),
            new_sequence(),
        );

        let closed = handle.closed();
        drop(handle);
        drop(closed);
    }

    #[test]
    fn connection_handle_can_be_cloned_without_message_clone() {
        let (tx, _rx) = unbounded::<Request<Fake>>();
        let (cancellations_tx, _) = unbounded::<RequestToken>();
        let handle = ConnectionHandle::<Fake>::new::<NoopCodec>(
            tx,
            cancellations_tx,
            Arc::new(Shared::new()),
            new_sequence(),
        );

        let _cloned = handle.clone();
    }

    #[test]
    fn dropping_response_stream_sends_cancellation() {
        let (tx, mut rx) = unbounded::<Request<Fake>>();
        let (cancellations_tx, mut cancellations_rx) =
            unbounded::<RequestToken>();
        let handle = ConnectionHandle::<Fake>::new::<NoopCodec>(
            tx,
            cancellations_tx,
            Arc::new(Shared::new()),
            new_sequence(),
        );

        let response = handle
            .request(
                NetlinkMessage::new(
                    NetlinkHeader::default(),
                    NetlinkPayload::InnerMessage(Fake),
                ),
                SocketAddr::new(0, 0),
            )
            .unwrap();
        let request = rx.try_recv().unwrap();
        assert!(cancellations_rx.try_recv().is_err());

        drop(response);

        let cancelled = cancellations_rx.try_recv().unwrap();
        assert!(cancelled.is_same_request(&request.token));
    }
}
