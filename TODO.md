# TODO

## Pre-1.0 fixes

- Define cancellation semantics for `NetlinkResponseStream`. Dropping a
  response stream before its reply currently leaves its request in
  `Protocol::pending_requests` until a reply arrives or the connection
  terminates. If the destination never replies, the entry is never
  removed. Decide whether dropping the stream should cancel the pending
  request before the final 1.0.0 release.
