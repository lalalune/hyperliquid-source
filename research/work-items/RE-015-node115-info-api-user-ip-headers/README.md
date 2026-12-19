# RE-015 node #115 info-api: proxy header names in UserIp::from_headers are not in the binary

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue: #3921. Static reading only; the captured binary is not executed. No window registered, no gate changed.

`census.py` reads the header names that `UserIp::from_headers` (src/info-api/src/router.rs) matches with
`eq_ignore_ascii_case`, counts each name case-insensitively over the whole #115 file, and locates the
`info_server/src/user_ip.rs` panic Location and its RIP-relative code references. Output: `observations.json`;
run log: `offline.log`.

## Observations

- 11 header names are matched by the current source. 10 of them occur 0 times anywhere in #115 (any case):
  ali-cdn-real-ip, cf-connecting-ip, cloudfront-viewer-address, fastly-client-ip, fly-client-ip,
  x-appengine-user-ip, x-azure-clientip, x-forwarded-for, x-nf-client-connection-ip, x-real-ip.
- `forwarded` occurs 7 times: 6 inside the http crate standard header name table
  (`...expiresforwardedif-modified-since...`) and once in the message `forwarded in msg`.
- Controls present once each: `info_server/src/user_ip.rs`,
  `axum::extract::connect_info::ConnectInfo<core::net::socket_addr::SocketAddr>`, and the axum
  `Extension of type ... was not found` message.
- The only user_ip.rs Location is at `0x6450438` (line 28, column 48). It is loaded at `0x2e3fe6c` and
  `0x2e40f46`, both inside the registered handler window `0x2e3ed10..0x2e414d3`, as the argument of the
  GOT calls to `core::panicking::panic_const::panic_const_async_fn_resumed` (0x1681e60) and
  `panic_const_async_fn_resumed_panic` (0x1681e80).

## Inferences

- #115 cannot compare any of the 10 absent names as text, so the source chain that ranks them is not
  #115 behaviour. A header looked up through the http static `FORWARDED` constant would not need the
  text, so the binary neither proves nor excludes a `Forwarded` lookup.
- user_ip.rs line 28 opens an `async fn` whose state machine is inlined into `0x2e3ed10`; with the
  ConnectInfo<SocketAddr> type name present, the most likely #115 source is an axum extractor or
  middleware that takes the client IP from the socket peer.

## Unknowns

- Whether #115 reads any proxy header (through a non-text HeaderName) and the exact UserIp type.
- The header chain was introduced in cc8fcf1f19 and extended by later commits.

## Outcome

- The header chain was removed from src/: `UserIp::from_peer` takes the socket peer, and hl-node no longer
  collects proxy headers. `census.py` now keeps the 11 recorded names instead of reading them from source.
