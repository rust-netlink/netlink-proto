// SPDX-License-Identifier: MIT

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use futures_channel::mpsc::UnboundedReceiver;
use futures_util::stream::{FusedStream, Stream};
use netlink_packet_core::NetlinkMessage;

use crate::{NetlinkProtoError, sys::SocketAddr};

/// A stream of unsolicited messages received from a netlink connection.
///
/// This type hides the underlying channel implementation so that the crate can
/// change it without breaking the public API.
#[derive(Debug)]
pub struct NetlinkUnsolicitedStream<T> {
    receiver: UnboundedReceiver<(NetlinkMessage<T>, SocketAddr)>,
}

impl<T> NetlinkUnsolicitedStream<T> {
    pub(crate) fn new(
        receiver: UnboundedReceiver<(NetlinkMessage<T>, SocketAddr)>,
    ) -> Self {
        Self { receiver }
    }

    /// Close the receiving half of the stream.
    ///
    /// Messages that are already queued can still be read until the stream is
    /// drained; any message sent afterwards is dropped.
    pub fn close(&mut self) {
        self.receiver.close();
    }
}

impl<T> Stream for NetlinkUnsolicitedStream<T> {
    type Item = (NetlinkMessage<T>, SocketAddr);

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.receiver).poll_next(cx)
    }
}

impl<T> FusedStream for NetlinkUnsolicitedStream<T> {
    fn is_terminated(&self) -> bool {
        self.receiver.is_terminated()
    }
}

/// A stream of responses to a request sent through a
/// [`ConnectionHandle`](crate::ConnectionHandle).
///
/// This type hides the underlying channel implementation so that the crate can
/// change it without breaking the public API.
#[derive(Debug)]
pub struct NetlinkResponseStream<T> {
    receiver: UnboundedReceiver<Result<NetlinkMessage<T>, NetlinkProtoError>>,
}

impl<T> NetlinkResponseStream<T> {
    pub(crate) fn new(
        receiver: UnboundedReceiver<
            Result<NetlinkMessage<T>, NetlinkProtoError>,
        >,
    ) -> Self {
        Self { receiver }
    }
}

impl<T> Stream for NetlinkResponseStream<T> {
    type Item = Result<NetlinkMessage<T>, NetlinkProtoError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.receiver).poll_next(cx)
    }
}

impl<T> FusedStream for NetlinkResponseStream<T> {
    fn is_terminated(&self) -> bool {
        self.receiver.is_terminated()
    }
}
