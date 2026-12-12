# TODO
- Decide whether to forward error-bearing `NLMSG_DONE`. `Connection` drops
  `Done` messages unless `Connection::set_forward_done(true)` is called,
  so callers may not see a late dump failure. Consider forwarding `Done`
  when its code is nonzero, or enabling `Done` forwarding by default.
