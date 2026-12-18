# RE-002 · native-tls `init_trust` Once closures

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: foundation. Dependency: `vendored-crates` (native-tls 0.2.12, openssl-probe 0.1.6,
std of rustc 1.95.0). Status: two complete functions match. No gate is claimed.

## Question

What are the 34-byte FDE at 0x475c800 and the 31-byte FDE at 0x475c830?

## Observations

- Both load a pointer from `[rdi]`, read and clear one byte through it, and tail-jump through the GOT slot
  0x64eb108 when the byte was set. Its RELATIVE value 0x5bae120 is the registered openssl-probe init body.
  Otherwise they call the GOT slot 0x64df830 (`core::option::unwrap_failed`) with the panic Location
  0x64960f8, which reads `library/std/src/sync/once.rs` line 159 column 50.
- The only reference to both is the vtable at 0x64960d0 (slots 0x64960e8 = 0x475c830, 0x64960f0 = 0x475c800),
  and the only code that loads that vtable is 0x475c2e0, a function that also calls OpenSSL context setup
  through the GOT (for example `SSL_CTX_use_certificate`, slot 0x64eb100).
- native-tls 0.2.12 `src/imp/openssl.rs` has `fn init_trust() { static ONCE: Once = Once::new();
  ONCE.call_once(openssl_probe::init_ssl_cert_env_vars); }`. native-tls 0.2.13 and 0.2.14 no longer use a `Once`
  there (they call `openssl_probe::probe`); 0.2.11 has the same `init_trust`.

## Result

Counts from `census.py --verify` (see `offline.log`): 2 windows, 65 bytes, 41 raw-equal bytes, 24 bytes of relocation fields, 2 distinct compiled bodies, and no other differing byte. Callee roles against registered labels: 4 same.

## Method

`harness/` is a binary that calls `native_tls::TlsConnector::new` and `TlsConnector::builder().build`,
built with rustc 1.95.0, ThinLTO, opt-level 3, overflow checks and tikv-jemallocator (the lock pins native-tls 0.2.12).
`census.py --generate` takes every `Once::call_once::{{closure}}` and `FnOnce::call_once{{vtable.shim}}` from the
post-LTO native-tls objects (`-C save-temps`), compares them with unregistered FDEs of the same length outside the
relocation fields, and resolves each field: the GOT slots must hold the registered destinations whose labels name the
same callee, and the Location must have the same file, line and column. `--rebuild` requires the committed bodies in a
fresh build; `--verify` rechecks everything from the committed files. `target.py` differs from the copy in
RE-002-node115-p19-l1map-rmp-encoders in one place: a reference into a merged constant section that starts a
pointer record is checked as a 24-byte panic Location.

## Inferences and unknowns

- Inference: the node links native-tls 0.2.11 or 0.2.12 (both have this `init_trust`); the closures do not tell
  the two apart. versions.tsv in RE-002-node115-data-objects does not settle the native-tls version either.
- The two closures are std generics instantiated for native-tls: dependency code, not first-party credit.
- 0x475c2e0 (1,297 B) is probably `TlsConnector::new` or the acceptor builder; it is not compared here.
