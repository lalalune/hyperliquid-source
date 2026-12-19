RE-001-i3925-p01-tls-write
==========================

Issue #3925, part list vaults-p01. One #115 function, 477 bytes, matches a function compiled from the openssl 0.10.73
crate source outside its six relocation fields (455 of 477 bytes raw-equal). It is upstream code, not vaults code: it was
on the vaults-p01 list only by address proximity.

Window
------
- 0x14cb260..0x14cb43d (477 B): `<openssl::ssl::SslStream<S> as std::io::Write>::write`, the loop that calls
  `SSL_write_ex` and retries while the error is `WANT_READ` without an I/O error, otherwise converts the
  `openssl::ssl::Error` into `std::io::Error` (`io::Error::new(Other, e)` when it holds no I/O error).
  Registered as component foundation, dependency vendored-crates.

Observations (from #115)
------------------------
- Calls `SSL_write_ex` twice through GOT slot 0x64e00a8 (R_X86_64_GLOB_DAT SSL_write_ex@OPENSSL_3.0.0), then
  `make_error` 0x14cdba0, `drop_in_place::<io::Error>` 0x14c4d00, `io::Error::new` through GOT 0x64e00b0 and
  `_rjem_sdallocx` through GOT 0x64df4a0 (ErrorStack Vec of 0x48-byte entries).
- One direct caller, 0x15d2717 (E8 rel32 scan of .text). The owner table (RE-001-node115-function-owners) gives
  `lead crate:tokio_native_tls` by its caller.

Method
------
`harness/` is the hyper 0.14.16 / hyper-tls 0.5.0 probe of RE-002-i3929-hyper-fork-tls-tracing-log-census with the
lock moved to native-tls 0.2.14 and openssl 0.10.73 (the release RE-002-data-objects versions.tsv and
RE-002-tls-openssl-read prove), hyper's `stream` feature in the manifest and 14 codegen units for the probe crate
(RE-002-tls-openssl-read uses 14 units for the long read_uninit). rustc 1.95.0, thin LTO, overflow checks,
CARGO_INCREMENTAL=0. `packet.py` (same script as the other p01 packets) checks every relocation:
- 0x27, 0x90: SSL_write_ex -> GOT 0x64e00a8, external SSL_write_ex
- 0x5a: _rjem_sdallocx -> GOT 0x64df4a0 (0x635de30), allocator not in the build (declared only)
- 0x76: drop_in_place::<std::io::Error> -> 0x14c4d00, function equal
- 0xa3: SslStream::make_error -> 0x14cdba0, function equal
- 0x1cc: std::io::Error::new -> GOT 0x64e00b0 (0x15ea120), function equal

No relocation value is taken from #115 to build the body. Codegen-unit sweep (offline.log): 14 units give 477 bytes,
16 give 461, and 1, 2, 3, 4 and 8 inline it into its caller. 14 units is a build hypothesis that reproduces the body;
it is not proved to be the node's setting for that crate.

Reproduce
---------
    sh research/work-items/RE-001-i3925-p01-tls-write/rebuild.sh $TMPDIR/somewhere   (needs the offline cargo registry)
    python3 -B research/work-items/RE-001-i3925-p01-tls-write/packet.py --verify      (saved body against #115)
