# TODO

## Pre-1.0 fixes

- Fix docs built without `tokio_socket`. The `new_connection` links in
  `new_connection_with_socket`, `new_connection_with_codec`, and
  `from_socket_with_codec` are unresolved when `new_connection` is
  feature-gated out, so `cargo doc --no-default-features` fails with
  `-D warnings`.
- Decide whether to forward error-bearing `NLMSG_DONE`. `Connection` drops
  `Done` messages unless `Connection::set_forward_done(true)` is called,
  so callers may not see a late dump failure. Consider forwarding `Done`
  when its code is nonzero, or enabling `Done` forwarding by default.
