// SPDX-License-Identifier: MIT

use std::{
    fmt::Debug,
    io,
    marker::PhantomData,
    mem::size_of,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::{Sink, Stream, ready};
use log::{error, trace, warn};
use netlink_packet_core::{
    DecodeError, DecodeErrorKind, NetlinkDeserializable, NetlinkHeader,
    NetlinkMessage, NetlinkMessagePayload, NetlinkPayload,
};

use crate::codecs::NLMSG_ALIGNTO;
use crate::sys::{AsyncSocket, SocketAddr};
use crate::{NetlinkMessageCodec, NetlinkProtoError};

/// Buffer overrun condition
const ENOBUFS: i32 = 105;

/// Data lost.
const NLMSG_OVERRUN: u16 = 4;

/// Add the padding required before another netlink message.
fn pad_to_netlink_alignment(writer: &mut Vec<u8>) {
    let padding =
        (NLMSG_ALIGNTO - writer.len() % NLMSG_ALIGNTO) % NLMSG_ALIGNTO;
    writer.resize(writer.len() + padding, 0);
}

/// A framed netlink socket using the fallible encoding API.
pub(crate) struct NetlinkFramed<T, S, C> {
    socket: S,
    // see https://doc.rust-lang.org/nomicon/phantom-data.html
    // "invariant" seems like the safe choice; using `fn(T) -> T`
    // should make it invariant but still Send+Sync.
    msg_type: PhantomData<fn(T) -> T>, // invariant
    codec: PhantomData<fn(C) -> C>,    // invariant
    reader: Vec<u8>,
    reader_offset: usize,
    reader_end: usize,
    writer: Vec<u8>,
    in_addr: SocketAddr,
    out_addr: SocketAddr,
    flushed: bool,
}

impl<T, S, C> Stream for NetlinkFramed<T, S, C>
where
    T: NetlinkDeserializable + Debug,
    S: AsyncSocket,
    C: NetlinkMessageCodec,
{
    type Item = Result<(NetlinkMessage<T>, SocketAddr), NetlinkProtoError>;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let Self {
            socket,
            in_addr,
            reader,
            reader_offset,
            reader_end,
            ..
        } = Pin::get_mut(self);

        let mut received = false;
        loop {
            match C::decode::<T>(&reader[*reader_offset..*reader_end]) {
                Ok(Some((item, consumed))) => {
                    let available = *reader_end - *reader_offset;
                    if consumed == 0 || consumed > available {
                        let error = DecodeError::new(
                            DecodeErrorKind::InvalidValue,
                            format!(
                                "codec consumed {consumed} bytes from a \
                                 {available}-byte datagram"
                            ),
                        );
                        return Poll::Ready(Some(Err(
                            NetlinkProtoError::Decode(error),
                        )));
                    }
                    *reader_offset += consumed;
                    return Poll::Ready(Some(Ok((item, *in_addr))));
                }
                Ok(None) => {}
                Err(e) => {
                    return Poll::Ready(Some(Err(NetlinkProtoError::from(e))));
                }
            }

            *reader_offset = 0;
            *reader_end = 0;

            // A stream of discarded datagrams must not keep a single
            // poll_next call busy forever.
            if received {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            received = true;
            let (len, addr) = match ready!(socket.poll_recv_from(cx, reader)) {
                Ok(result) => result,
                // When receiving messages in multicast mode (i.e. we
                // subscribed to notifications), the kernel will not wait
                // for us to read datagrams before sending more.
                // The receive buffer has a finite size, so once it is full
                // (no more message can fit in), new messages will be
                // dropped and recv calls will return `ENOBUFS`.
                // This needs to be handled for applications to
                // resynchronize with the contents of the kernel if
                // necessary.
                // We don't need to do anything special:
                // - contents of the reader is still valid because we won't have
                //   partial messages in there anyways (large enough buffer)
                // - contents of the socket's internal buffer is still valid
                //   because the kernel won't put partial data in it
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                    warn!("netlink socket buffer full");
                    let mut hdr = NetlinkHeader::default();
                    hdr.length = size_of::<NetlinkHeader>() as u32;
                    hdr.message_type = NLMSG_OVERRUN;
                    let msg = NetlinkMessage::new(
                        hdr,
                        NetlinkPayload::Overrun(Vec::new()),
                    );
                    return Poll::Ready(Some(Ok((msg, SocketAddr::new(0, 0)))));
                }
                Err(e) => {
                    error!("failed to read from netlink socket: {:?}", e);
                    return Poll::Ready(Some(Err(NetlinkProtoError::from(e))));
                }
            };

            *reader_end = len;
            *in_addr = addr;
        }
    }
}

impl<T, S, C> Sink<(NetlinkMessage<T>, SocketAddr)> for NetlinkFramed<T, S, C>
where
    T: NetlinkMessagePayload + Debug,
    S: AsyncSocket,
    C: NetlinkMessageCodec,
{
    type Error = NetlinkProtoError;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if !self.flushed {
            match self.poll_flush(cx)? {
                Poll::Ready(()) => {}
                Poll::Pending => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(()))
    }

    fn start_send(
        self: Pin<&mut Self>,
        item: (NetlinkMessage<T>, SocketAddr),
    ) -> Result<(), Self::Error> {
        trace!("sending frame");
        let (frame, out_addr) = item;
        let pin = self.get_mut();
        let start = pin.writer.len();
        pad_to_netlink_alignment(&mut pin.writer);
        if let Err(error) = C::encode(&frame, &mut pin.writer) {
            pin.writer.truncate(start);
            return Err(NetlinkProtoError::from(error));
        }
        pin.out_addr = out_addr;
        pin.flushed = false;
        trace!("frame encoded; length={}", pin.writer.len());
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.flushed {
            return Poll::Ready(Ok(()));
        }

        trace!("flushing frames; length={}", self.writer.len());
        let Self {
            ref mut socket,
            ref mut out_addr,
            ref mut writer,
            ..
        } = *self;

        let n = match ready!(socket.poll_send_to(
            cx,
            writer.as_slice(),
            out_addr
        )) {
            Ok(n) => n,
            Err(e) => {
                return Poll::Ready(Err(NetlinkProtoError::SocketIo(e)));
            }
        };
        trace!("written {}", n);

        let wrote_all = n == self.writer.len();
        self.writer.clear();
        self.flushed = true;

        let result = if wrote_all {
            Ok(())
        } else {
            Err(NetlinkProtoError::SocketIo(io::Error::other(
                "failed to write entire datagram to socket",
            )))
        };

        Poll::Ready(result)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

// The theoretical max netlink packet size is 32KB for a netlink
// message since Linux 4.9 (16KB before). See:
// https://git.kernel.org/pub/scm/linux/kernel/git/davem/net-next.git/commit/?id=d35c99ff77ecb2eb239731b799386f3b3637a31e
const INITIAL_READER_CAPACITY: usize = 64 * 1024;
const INITIAL_WRITER_CAPACITY: usize = 8 * 1024;

impl<T, S, C> NetlinkFramed<T, S, C> {
    /// Queue an already-encoded netlink message for sending.
    ///
    /// This is used by [`Connection`](crate::Connection) so that messages are
    /// only encoded once, when the request is submitted through the handle.
    pub(crate) fn start_send_encoded(
        &mut self,
        buffer: &[u8],
        addr: SocketAddr,
    ) {
        pad_to_netlink_alignment(&mut self.writer);
        self.writer.extend_from_slice(buffer);
        self.out_addr = addr;
        self.flushed = false;
    }

    /// Create a new `NetlinkFramed` backed by the given socket and codec.
    pub(crate) fn new(socket: S) -> Self {
        Self {
            socket,
            msg_type: PhantomData,
            codec: PhantomData,
            out_addr: SocketAddr::new(0, 0),
            in_addr: SocketAddr::new(0, 0),
            reader: vec![0; INITIAL_READER_CAPACITY],
            reader_offset: 0,
            reader_end: 0,
            writer: Vec::with_capacity(INITIAL_WRITER_CAPACITY),
            flushed: true,
        }
    }

    /// Return whether encoded data remains to be sent to the socket.
    pub(crate) fn has_pending_writes(&self) -> bool {
        !self.flushed
    }

    /// Return a reference to the underlying socket.
    ///
    /// # Note
    ///
    /// Care should be taken to not tamper with the underlying stream of data
    /// coming in as it may corrupt the stream of frames otherwise being worked
    /// with.
    pub(crate) fn get_ref(&self) -> &S {
        &self.socket
    }

    /// Return a mutable reference to the underlying socket.
    ///
    /// # Note
    ///
    /// Care should be taken to not tamper with the underlying stream of data
    /// coming in as it may corrupt the stream of frames otherwise being worked
    /// with.
    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.socket
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_core::{
        DecodeError, DecodeErrorKind, EmitWriter, Emitable, EncodeError,
        NetlinkDeserializable, NetlinkHeader, NetlinkMessage,
        NetlinkMessagePayload, NetlinkPayload,
    };

    use crate::codecs::{NLMSG_ALIGNTO, NetlinkCodec};
    use crate::sys::{AsyncSocket, SocketAddr};

    #[derive(Debug, PartialEq, Eq)]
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
            42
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

    fn message() -> NetlinkMessage<Fake> {
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(Fake),
        )
    }

    fn encoded() -> Vec<u8> {
        let mut buffer = Vec::new();
        NetlinkCodec::encode(&message(), &mut buffer).unwrap();
        buffer
    }

    #[test]
    fn start_send_encoded_pads_between_messages() {
        let first = encoded();
        let second = encoded();
        assert_eq!(first.len() % NLMSG_ALIGNTO, 3);

        let mut framed = NetlinkFramed::<Fake, (), NetlinkCodec>::new(());
        framed.start_send_encoded(&first, SocketAddr::new(0, 0));
        framed.start_send_encoded(&second, SocketAddr::new(0, 0));

        let padding = NLMSG_ALIGNTO - first.len() % NLMSG_ALIGNTO;
        assert_eq!(framed.writer.len(), first.len() + padding + second.len());
        assert_eq!(&framed.writer[first.len()..first.len() + padding], &[0]);

        let (decoded, consumed) = NetlinkCodec::decode::<Fake>(&framed.writer)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.payload, NetlinkPayload::InnerMessage(Fake));
        assert_eq!(consumed, first.len() + padding);

        let (decoded, consumed) =
            NetlinkCodec::decode::<Fake>(&framed.writer[consumed..])
                .unwrap()
                .unwrap();
        assert_eq!(decoded.payload, NetlinkPayload::InnerMessage(Fake));
        assert_eq!(consumed, second.len());
    }

    struct DatagramSocket {
        inner: netlink_sys::Socket,
        datagram: Vec<u8>,
    }

    impl DatagramSocket {
        fn new(datagram: Vec<u8>) -> Self {
            Self {
                inner: netlink_sys::Socket::new(0).unwrap(),
                datagram,
            }
        }
    }

    impl AsyncSocket for DatagramSocket {
        fn socket_ref(&self) -> &netlink_sys::Socket {
            &self.inner
        }

        fn from_socket(socket: netlink_sys::Socket) -> io::Result<Self> {
            Ok(Self {
                inner: socket,
                datagram: Vec::new(),
            })
        }

        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_send_to(
            &self,
            _cx: &mut Context<'_>,
            _buf: &[u8],
            _addr: &SocketAddr,
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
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
            buf[..self.datagram.len()].copy_from_slice(&self.datagram);
            Poll::Ready(Ok((self.datagram.len(), SocketAddr::new(0, 0))))
        }

        fn poll_recv_from_full(
            &self,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
            Poll::Pending
        }
    }

    struct BadCodec<const CONSUMED: usize>;

    impl<const CONSUMED: usize> NetlinkMessageCodec for BadCodec<CONSUMED> {
        fn decode<T>(
            _src: &[u8],
        ) -> Result<Option<(NetlinkMessage<T>, usize)>, DecodeError>
        where
            T: NetlinkDeserializable + Debug,
        {
            let header = NetlinkHeader::default();
            let payload = T::deserialize(&header, &[]).unwrap();
            Ok(Some((
                NetlinkMessage::new(
                    header,
                    NetlinkPayload::InnerMessage(payload),
                ),
                CONSUMED,
            )))
        }

        fn encode<T>(
            _msg: &NetlinkMessage<T>,
            _buf: &mut Vec<u8>,
        ) -> Result<(), EncodeError>
        where
            T: NetlinkMessagePayload + Debug,
        {
            Ok(())
        }
    }

    fn decode_error<C>() -> NetlinkProtoError
    where
        C: NetlinkMessageCodec,
    {
        let socket = DatagramSocket::new(vec![0; 16]);
        let mut framed = NetlinkFramed::<Fake, DatagramSocket, C>::new(socket);
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        match Pin::new(&mut framed).poll_next(&mut cx) {
            Poll::Ready(Some(Err(error))) => error,
            other => panic!("expected a decode error, got {other:?}"),
        }
    }

    #[test]
    fn invalid_codec_consumed_counts_are_reported() {
        for error in [
            decode_error::<BadCodec<0>>(),
            decode_error::<BadCodec<999>>(),
        ] {
            match error {
                NetlinkProtoError::Decode(error) => {
                    assert_eq!(error.kind(), DecodeErrorKind::InvalidValue);
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }
    }
}
