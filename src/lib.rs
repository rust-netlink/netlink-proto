// SPDX-License-Identifier: MIT

//! `netlink-proto` is an asynchronous implementation of the Netlink
//! protocol.
//!
//! # Example: listening for audit events
//!
//! This example shows how to use `netlink-proto` with the `tokio`
//! runtime to print audit events. It requires extra external
//! dependencies:
//!
//! - `futures = "^0.3"`
//! - `tokio = "^1.0"`
//! - `libc = "^0.2"`
//! - `netlink-packet-audit = "^0.1"`
//!
//! ```rust,ignore
//! use futures_util::stream::StreamExt;
//! use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_ACK,
//!     NLM_F_REQUEST};
//! use netlink_packet_audit::{
//!     AuditMessage,
//!     StatusMessage,
//! };
//! use std::process;
//!
//! use netlink_proto::{new_connection, sys::SocketAddr};
//!
//! const AUDIT_STATUS_ENABLED: u32 = 1;
//! const AUDIT_STATUS_PID: u32 = 4;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), String> {
//!     // Create a netlink socket. Here:
//!     //
//!     // - `conn` is a `Connection` that has the netlink socket. It's a
//!     //   `Future` that keeps polling the socket and must be spawned an
//!     //   the event loop.
//!     //
//!     // - `handle` is a `Handle` to the `Connection`. We use it to send
//!     //   netlink messages and receive responses to these messages.
//!     //
//!     // - `messages` is a stream through which we receive messages
//!     //   that we have not solicited, ie that are not
//!     //   response to a request we made. In this example, we'll receive
//!     //   the audit event through that stream.
//!     let (conn, mut handle, mut messages) = new_connection(libc::NETLINK_AUDIT)
//!         .map_err(|e| format!("Failed to create a new netlink connection: {}", e))?;
//!
//!     // Spawn the `Connection` so that it starts polling the netlink
//!     // socket in the background.
//!     tokio::spawn(conn);
//!
//!     // Use the `ConnectionHandle` to send a request to the kernel
//!     // asking it to start multicasting audit event messages.
//!     tokio::spawn(async move {
//!         // Craft the packet to enable audit events
//!         let mut status = StatusMessage::new();
//!         status.enabled = 1;
//!         status.pid = process::id();
//!         status.mask = AUDIT_STATUS_ENABLED | AUDIT_STATUS_PID;
//!         let payload = AuditMessage::SetStatus(status);
//!         let mut nl_msg = NetlinkMessage::from(payload);
//!         nl_msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
//!
//!         // We'll send unicast messages to the kernel.
//!         let kernel_unicast: SocketAddr = SocketAddr::new(0, 0);
//!         let mut response = match handle.request(nl_msg, kernel_unicast) {
//!             Ok(response) => response,
//!             Err(e) => {
//!                 eprintln!("{}", e);
//!                 return;
//!             }
//!         };
//!
//!         while let Some(message) = response.next().await {
//!             let message = match message {
//!                 Ok(message) => message,
//!                 Err(e) => {
//!                     eprintln!("connection error: {}", e);
//!                     return;
//!                 }
//!             };
//!             if let NetlinkPayload::Error(err_message) = message.payload {
//!                 eprintln!("Received an error message: {:?}", err_message);
//!                 return;
//!             }
//!         }
//!     });
//!
//!     // Finally, start receiving events through the `messages` stream.
//!     println!("Starting to print audit events... press ^C to interrupt");
//!     while let Some(item) = messages.next().await {
//!         let (message, _addr) = match item {
//!             Ok(item) => item,
//!             Err(e) => {
//!                 eprintln!("connection error: {}", e);
//!                 break;
//!             }
//!         };
//!         if let NetlinkPayload::Error(err_message) = message.payload {
//!             eprintln!("received an error message: {:?}", err_message);
//!         } else {
//!             println!("{:?}", message);
//!         }
//!     }
//!
//!     Ok(())
//! }
//! ```
//!
//! # Example: dumping all the machine's links
//!
//! This example shows how to use `netlink-proto` with the ROUTE
//! protocol.
//!
//! The `Connection` is spawned so it keeps polling the netlink socket in the
//! background, while the handle sends the dump request. The returned response
//! stream yields the messages that belong to that request.
//!
//! ```rust,no_run
//! # #[cfg(feature = "tokio_socket")]
//! # mod example {
//! use futures_util::StreamExt;
//!
//! use netlink_packet_core::{
//!     DecodeError,
//!     Emitable,
//!     EmitWriter,
//!     EncodeError,
//!     NetlinkDeserializable,
//!     NetlinkHeader,
//!     NetlinkMessage,
//!     NetlinkMessagePayload,
//!     NetlinkPayload,
//!     NLM_F_REQUEST, NLM_F_DUMP
//! };
//!
//! use netlink_proto::{new_connection, sys::SocketAddr};
//!
//! // Minimal raw ROUTE message so this example does not depend on
//! // `netlink-packet-route`.
//! #[derive(Debug)]
//! struct RawRouteMessage {
//!     message_type: u16,
//!     payload: Vec<u8>,
//! }
//!
//! impl RawRouteMessage {
//!     fn get_link() -> Self {
//!         Self {
//!             message_type: 18,     // RTM_GETLINK
//!             payload: vec![0; 16], // empty ifinfomsg
//!         }
//!     }
//! }
//!
//! impl Emitable for RawRouteMessage {
//!     fn emit_value(
//!         &self,
//!         out: &mut EmitWriter<'_>,
//!     ) -> Result<(), EncodeError> {
//!         out.extend_from_slice(&self.payload);
//!         Ok(())
//!     }
//! }
//!
//! impl NetlinkMessagePayload for RawRouteMessage {
//!     fn message_type(&self) -> u16 {
//!         self.message_type
//!     }
//! }
//!
//! impl NetlinkDeserializable for RawRouteMessage {
//!     fn deserialize(
//!         header: &NetlinkHeader,
//!         payload: &[u8],
//!     ) -> Result<Self, DecodeError> {
//!         Ok(Self {
//!             message_type: header.message_type,
//!             payload: payload.to_vec(),
//!         })
//!     }
//! }
//!
//! #[tokio::main]
//! async fn main() -> Result<(), String> {
//!     // Create the netlink socket. Here, we won't use the channel that
//!     // receives unsolicited messages.
//!     let (conn, mut handle, _) = new_connection(libc::NETLINK_ROUTE)
//!         .map_err(|e| format!("Failed to create a new netlink connection: {}", e))?;
//!
//!     // Spawn the `Connection` in the background
//!     tokio::spawn(conn);
//!
//!     // Create the netlink message that requests the links to be dumped
//!     let mut nl_hdr = NetlinkHeader::default();
//!     nl_hdr.flags = NLM_F_DUMP | NLM_F_REQUEST;
//!
//!     let msg = NetlinkMessage::new(
//!         nl_hdr,
//!         NetlinkPayload::InnerMessage(RawRouteMessage::get_link()),
//!     );
//!
//!     // Send the request
//!     let mut response = handle
//!         .request(msg, SocketAddr::new(0, 0))
//!         .map_err(|e| format!("Failed to send request: {}", e))?;
//!
//!     // Print all the messages received in response. The stream yields
//!     // `Err` if the connection dies before the dump completes.
//!     loop {
//!         match response.next().await {
//!             Some(Ok(packet)) => println!("<<< {:?}", packet),
//!             Some(Err(e)) => eprintln!("connection error: {}", e),
//!             None => break,
//!         }
//!     }
//!
//!     Ok(())
//! }
//! # }
//! ```
//!
//! # Closing a connection
//!
//! The [`Connection`] future keeps running until one of the following
//! happens:
//!
//! - **Every handle and the unsolicited stream are dropped.** Once every
//!   [`ConnectionHandle`] clone is dropped and the [`NetlinkUnsolicitedStream`]
//!   is dropped or closed, the connection sends the requests already queued,
//!   waits for pending responses, and resolves to `Ok(())`. As long as the
//!   unsolicited stream is alive, the connection keeps running so that
//!   multicast messages are still received, even if no handle is left.
//! - **[`ConnectionHandle::shutdown`] is called.** New requests are rejected on
//!   every clone of the handle. Queued requests and pending responses are still
//!   handled as above, but the unsolicited stream no longer keeps the
//!   connection running: once the shutdown finishes, the stream ends after its
//!   queued messages have been read. Use this when the unsolicited stream is
//!   owned by another task.
//! - **The `Connection` future is dropped**, for instance because its task was
//!   aborted. Pending response streams and the unsolicited stream receive
//!   [`NetlinkProtoError::ConnectionClosed`] as their final item.
//! - **The socket fails.** The error is delivered as the final item of pending
//!   response streams and of the unsolicited stream, and the future resolves to
//!   `Err`.
//!
//! [`ConnectionHandle::closed`] resolves once the connection has terminated: to
//! `Ok(())` after a clean shutdown, or to the error otherwise. In the first two
//! cases, a pending request whose reply never arrives keeps the connection
//! running; drop or close its [`NetlinkResponseStream`] to stop waiting for
//! it.
//!
//! This example stops a connection whose unsolicited stream is read by
//! another task:
//!
//! ```rust,no_run
//! # #[cfg(feature = "tokio_socket")]
//! # mod example {
//! # use netlink_proto::packet_core::{
//! #     DecodeError, EmitWriter, Emitable, EncodeError, NetlinkDeserializable,
//! #     NetlinkHeader, NetlinkMessagePayload,
//! # };
//! # #[derive(Debug)]
//! # struct Message;
//! # impl Emitable for Message {
//! #     fn emit_value(
//! #         &self,
//! #         _out: &mut EmitWriter<'_>,
//! #     ) -> Result<(), EncodeError> {
//! #         Ok(())
//! #     }
//! # }
//! # impl NetlinkMessagePayload for Message {
//! #     fn message_type(&self) -> u16 {
//! #         0
//! #     }
//! # }
//! # impl NetlinkDeserializable for Message {
//! #     fn deserialize(
//! #         _header: &NetlinkHeader,
//! #         _payload: &[u8],
//! #     ) -> Result<Self, DecodeError> {
//! #         Ok(Message)
//! #     }
//! # }
//! use futures_util::StreamExt;
//! use netlink_proto::new_connection;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // `Message` is the payload type of the protocol, for instance
//!     // `netlink_packet_route::RouteNetlinkMessage`.
//!     let (conn, handle, mut messages) =
//!         new_connection::<Message>(libc::NETLINK_ROUTE)?;
//!     let conn = tokio::spawn(conn);
//!
//!     // This task owns the unsolicited stream, so dropping `handle` alone
//!     // would not stop the connection.
//!     let listener = tokio::spawn(async move {
//!         while let Some(item) = messages.next().await {
//!             match item {
//!                 Ok((message, _source)) => println!("{message:?}"),
//!                 Err(e) => eprintln!("connection error: {e}"),
//!             }
//!         }
//!     });
//!
//!     // Send requests through `handle` here.
//!
//!     // Reject new requests, finish the pending ones, then stop.
//!     handle.shutdown().await?;
//!     // The unsolicited stream ends once the shutdown has finished.
//!     listener.await?;
//!     conn.await??;
//!     Ok(())
//! }
//! # }
//! ```
mod codecs;
pub use crate::codecs::{NetlinkCodec, NetlinkMessageCodec};

mod framed;

mod stream;
pub use crate::stream::{NetlinkResponseStream, NetlinkUnsolicitedStream};

mod protocol;
pub(crate) use self::protocol::{Protocol, RequestToken, Response};
pub(crate) type Request<T> = self::protocol::Request<
    UnboundedSender<
        Result<crate::packet::NetlinkMessage<T>, crate::NetlinkProtoError>,
    >,
>;
pub(crate) type UnsolicitedItem<T> = Result<
    (crate::packet::NetlinkMessage<T>, crate::sys::SocketAddr),
    crate::NetlinkProtoError,
>;
mod shutdown;

mod connection;
pub use crate::connection::Connection;
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
use crate::connection::DefaultSocket;

mod errors;
pub use crate::errors::NetlinkProtoError;

mod handle;
pub use crate::handle::{
    ConnectionClosedFuture, ConnectionHandle, ReplyExpectation,
};

use futures_channel::mpsc::{UnboundedSender, unbounded};
use std::{
    fmt::Debug,
    sync::{Arc, atomic::AtomicU32},
};

/// Re-export of `netlink-packet-core`, whose types are part of this
/// crate's public API.
pub use netlink_packet_core as packet_core;

pub(crate) use netlink_packet_core as packet;

/// Netlink socket types and addresses re-exported from `netlink-sys`.
pub mod sys {
    pub use netlink_sys::{AsyncSocket, AsyncSocketExt, Socket, SocketAddr};

    #[cfg(feature = "tokio_socket")]
    pub use netlink_sys::TokioSocket;

    #[cfg(feature = "async_io_socket")]
    pub use netlink_sys::AsyncIoSocket;
}

/// Create a new Netlink connection for the given Netlink protocol, and returns
/// a handle to that connection as well as a stream of unsolicited messages
/// received by that connection (unsolicited here means messages that are not a
/// response to a request made by the `Connection`). `Connection<T>` wraps a
/// Netlink socket and implements the Netlink protocol.
///
/// `protocol` must be a netlink protocol number, such as
/// `libc::NETLINK_ROUTE`.
///
/// `T` is the type of netlink messages used for this protocol. For instance, if
/// you're using the `NETLINK_AUDIT` protocol with the `netlink-packet-audit`
/// crate, `T` will be `netlink_packet_audit::AuditMessage`. More generally, `T`
/// is anything that can be serialized and deserialized into a Netlink message.
/// See the `netlink_packet_core` documentation for details about the
/// `NetlinkMessagePayload` and `NetlinkDeserializable` traits.
///
/// Most of the time, users will want to spawn the `Connection` on an async
/// runtime, and use the handle to send messages.
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection<T>(
    protocol: i32,
) -> Result<
    (
        Connection<T>,
        ConnectionHandle<T>,
        NetlinkUnsolicitedStream<T>,
    ),
    NetlinkProtoError,
>
where
    T: Debug
        + packet::NetlinkMessagePayload
        + packet::NetlinkDeserializable
        + Unpin,
{
    new_connection_with_codec::<T, NetlinkCodec>(protocol)
}

#[cfg_attr(
    any(feature = "tokio_socket", feature = "async_io_socket"),
    doc = "Variant of [`new_connection`] that allows specifying a socket type \
           to use for async handling"
)]
#[cfg_attr(
    not(any(feature = "tokio_socket", feature = "async_io_socket")),
    doc = "Variant of `new_connection` that allows specifying a socket type \
           to use for async handling"
)]
#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<T, S>(
    protocol: i32,
) -> Result<
    (
        Connection<T, S>,
        ConnectionHandle<T>,
        NetlinkUnsolicitedStream<T>,
    ),
    NetlinkProtoError,
>
where
    T: Debug
        + packet::NetlinkMessagePayload
        + packet::NetlinkDeserializable
        + Unpin,
    S: sys::AsyncSocket,
{
    new_connection_with_socket_and_codec::<T, S, NetlinkCodec>(protocol)
}

/// Create the sequence number counter shared by a connection and its handle.
///
/// Sequence `0` is reserved for unsolicited kernel messages, so request
/// numbering starts at `1`.
fn new_sequence() -> Arc<AtomicU32> {
    Arc::new(AtomicU32::new(1))
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[cfg_attr(
    any(feature = "tokio_socket", feature = "async_io_socket"),
    doc = "Variant of [`new_connection`] that allows specifying a codec"
)]
#[cfg_attr(
    not(any(feature = "tokio_socket", feature = "async_io_socket")),
    doc = "Variant of `new_connection` that allows specifying a codec"
)]
#[allow(clippy::type_complexity)]
pub fn new_connection_with_codec<T, C>(
    protocol: i32,
) -> Result<
    (
        Connection<T, DefaultSocket, C>,
        ConnectionHandle<T>,
        NetlinkUnsolicitedStream<T>,
    ),
    NetlinkProtoError,
>
where
    T: Debug
        + packet::NetlinkMessagePayload
        + packet::NetlinkDeserializable
        + Unpin,
    C: NetlinkMessageCodec,
{
    new_connection_with_socket_and_codec::<T, DefaultSocket, C>(protocol)
}

#[cfg_attr(
    any(feature = "tokio_socket", feature = "async_io_socket"),
    doc = "Variant of [`new_connection`] that allows specifying a socket type \
           and a special codec"
)]
#[cfg_attr(
    not(any(feature = "tokio_socket", feature = "async_io_socket")),
    doc = "Variant of `new_connection` that allows specifying a socket type \
           and a special codec"
)]
#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket_and_codec<T, S, C>(
    protocol: i32,
) -> Result<
    (
        Connection<T, S, C>,
        ConnectionHandle<T>,
        NetlinkUnsolicitedStream<T>,
    ),
    NetlinkProtoError,
>
where
    T: Debug
        + packet::NetlinkMessagePayload
        + packet::NetlinkDeserializable
        + Unpin,
    S: sys::AsyncSocket,
    C: NetlinkMessageCodec,
{
    let (requests_tx, requests_rx) = unbounded::<Request<T>>();
    let (cancellations_tx, cancellations_rx) = unbounded::<RequestToken>();
    let (messages_tx, messages_rx) = unbounded::<UnsolicitedItem<T>>();
    let (close_tx, close_rx) = unbounded::<()>();
    let shared = Arc::new(shutdown::Shared::new());
    let sequence = new_sequence();
    Ok((
        Connection::new(
            requests_rx,
            cancellations_rx,
            messages_tx,
            close_rx,
            shared.clone(),
            protocol,
        )?,
        ConnectionHandle::<T>::new::<C>(
            requests_tx,
            cancellations_tx,
            shared,
            sequence,
        ),
        NetlinkUnsolicitedStream::new(messages_rx, close_tx),
    ))
}

#[cfg_attr(
    any(feature = "tokio_socket", feature = "async_io_socket"),
    doc = "Variant of [`new_connection`] that takes an existing socket"
)]
#[cfg_attr(
    not(any(feature = "tokio_socket", feature = "async_io_socket")),
    doc = "Variant of `new_connection` that takes an existing socket"
)]
#[allow(clippy::type_complexity)]
pub fn from_socket<T, S>(
    socket: S,
) -> (
    Connection<T, S>,
    ConnectionHandle<T>,
    NetlinkUnsolicitedStream<T>,
)
where
    T: Debug
        + packet::NetlinkMessagePayload
        + packet::NetlinkDeserializable
        + Unpin,
    S: sys::AsyncSocket,
{
    from_socket_with_codec::<T, S, NetlinkCodec>(socket)
}

#[cfg_attr(
    any(feature = "tokio_socket", feature = "async_io_socket"),
    doc = "Variant of [`new_connection`] that takes an existing socket and a \
           special codec"
)]
#[cfg_attr(
    not(any(feature = "tokio_socket", feature = "async_io_socket")),
    doc = "Variant of `new_connection` that takes an existing socket and a \
           special codec"
)]
#[allow(clippy::type_complexity)]
pub fn from_socket_with_codec<T, S, C>(
    socket: S,
) -> (
    Connection<T, S, C>,
    ConnectionHandle<T>,
    NetlinkUnsolicitedStream<T>,
)
where
    T: Debug
        + packet::NetlinkMessagePayload
        + packet::NetlinkDeserializable
        + Unpin,
    S: sys::AsyncSocket,
    C: NetlinkMessageCodec,
{
    let (requests_tx, requests_rx) = unbounded::<Request<T>>();
    let (cancellations_tx, cancellations_rx) = unbounded::<RequestToken>();
    let (messages_tx, messages_rx) = unbounded::<UnsolicitedItem<T>>();
    let (close_tx, close_rx) = unbounded::<()>();
    let shared = Arc::new(shutdown::Shared::new());
    let sequence = new_sequence();
    (
        Connection::from_socket(
            requests_rx,
            cancellations_rx,
            messages_tx,
            close_rx,
            shared.clone(),
            socket,
        ),
        ConnectionHandle::<T>::new::<C>(
            requests_tx,
            cancellations_tx,
            shared,
            sequence,
        ),
        NetlinkUnsolicitedStream::new(messages_rx, close_tx),
    )
}
