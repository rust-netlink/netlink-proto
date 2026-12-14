// SPDX-License-Identifier: MIT

use std::any::type_name;

use netlink_proto::{packet_core, sys};

#[test]
fn public_dependency_paths_are_reexported() {
    let _ = type_name::<packet_core::NetlinkHeader>();
    let _ = type_name::<sys::Socket>();
    let _ = type_name::<sys::SocketAddr>();
}
