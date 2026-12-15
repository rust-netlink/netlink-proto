// SPDX-License-Identifier: MIT

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use futures_channel::mpsc::{UnboundedReceiver, UnboundedSender};
use futures_util::stream::{FusedStream, Stream};
use netlink_packet_core::NetlinkMessage;

use crate::{NetlinkProtoError, RequestToken, UnsolicitedItem};

/// A stream of unsolicited messages received from a netlink connection.
///
/// This type hides the underlying channel implementation so that the crate can
/// change it without breaking the public API.
/// Each item is an `Ok` message together with its source address. If the
/// connection terminates before the stream is closed, the terminal error is
/// delivered as the final `Err` item, like
/// [`NetlinkResponseStream`].
#[derive(Debug)]
pub struct NetlinkUnsolicitedStream<T> {
    receiver: UnboundedReceiver<UnsolicitedItem<T>>,
    close_tx: Option<UnboundedSender<()>>,
}

impl<T> NetlinkUnsolicitedStream<T> {
    pub(crate) fn new(
        receiver: UnboundedReceiver<UnsolicitedItem<T>>,
        close_tx: UnboundedSender<()>,
    ) -> Self {
        Self {
            receiver,
            close_tx: Some(close_tx),
        }
    }

    /// Close the receiving half of the stream.
    ///
    /// Messages that are already queued can still be read until the stream is
    /// drained; any message sent afterwards is dropped.
    pub fn close(&mut self) {
        self.receiver.close();
        let _ = self.close_tx.take();
    }
}

impl<T> Stream for NetlinkUnsolicitedStream<T> {
    type Item = UnsolicitedItem<T>;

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
///
/// # Cancellation
///
/// Calling [`NetlinkResponseStream::close`] or dropping the stream cancels the
/// pending request: the connection stops tracking it instead of retaining it
/// until a reply arrives or the connection terminates. The request may already
/// have been sent, in which case it is not withdrawn from the destination. A
/// reply that arrives after the cancellation has been processed can no longer
/// be matched to this stream and is forwarded to the unsolicited message
/// stream instead.
///
/// Responses that are already queued can still be read after calling
/// [`NetlinkResponseStream::close`], until the stream is drained. Dropping the
/// stream discards them.
#[derive(Debug)]
pub struct NetlinkResponseStream<T> {
    receiver: UnboundedReceiver<Result<NetlinkMessage<T>, NetlinkProtoError>>,
    token: RequestToken,
    cancellations_tx: UnboundedSender<RequestToken>,
}

impl<T> NetlinkResponseStream<T> {
    pub(crate) fn new(
        receiver: UnboundedReceiver<
            Result<NetlinkMessage<T>, NetlinkProtoError>,
        >,
        token: RequestToken,
        cancellations_tx: UnboundedSender<RequestToken>,
    ) -> Self {
        Self {
            receiver,
            token,
            cancellations_tx,
        }
    }

    /// Close the receiving half of the stream and cancel the pending request.
    ///
    /// Cancellation only stops the connection from tracking the request; a
    /// request that has not been sent yet is still sent. Messages that are
    /// already queued can still be read until the stream is drained. Dropping
    /// the stream has the same effect, except that queued messages are
    /// discarded.
    pub fn close(&mut self) {
        self.receiver.close();
        if self.token.cancel() {
            let _ = self.cancellations_tx.unbounded_send(self.token.clone());
        }
    }
}

impl<T> Drop for NetlinkResponseStream<T> {
    fn drop(&mut self) {
        self.close();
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
