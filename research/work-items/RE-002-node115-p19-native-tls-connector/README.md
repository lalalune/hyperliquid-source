RE-002 #11389: native-tls 0.2.12 imp::openssl TlsConnector::new 0x475c2e0
=========================================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The captured node was only read, never executed. Lane vendored-crates-p19 (0x475c2e0 is on its part
list; the earlier packet RE-002-node115-p19-native-tls-once registered the init_trust closures it calls).

Result
------

**1 new window, 1,297 bytes**: 0x475c2e0..0x475c7f1 equals the harness build of
`native_tls::imp::TlsConnector::new` outside its relocation fields (1,133 of 1,133 non-relocation bytes), and every
relocation field resolves (see [offline.log](offline.log), produced by `verify.py`):

* 19 GOT references go to slots of the same 11 OpenSSL dynamic symbols as in the harness (TLS_method, SSL_CTX_ctrl,
  X509_STORE_new, SSL_CTX_set_cert_store, SSL_CTX_get_cert_store, X509_up_ref, X509_STORE_add_cert, X509_free,
  SSL_CTX_use_certificate, SSL_CTX_use_PrivateKey, SSL_CTX_free);
* the other GOT slots point at the registered openssl `SslConnector::builder` 0x5babea0, `ErrorStack::get` 0x5bad380,
  jemalloc `sdallocx` and std `Once::call`;
* `init_trust::ONCE` (0x64fdc18) and openssl-sys `INIT` (0x64fdfb4) are statics in .data, each reached at the same
  address by both of its references;
* the two `Once::call` closure vtables: 0x64960d0 points at the registered init_trust closures 0x475c800 / 0x475c830,
  0x64bd1d0 at 0x5baeca0 / 0x5baec70, whose instructions equal the harness openssl-sys init closures;
* the 40-byte switch table 0x7e0448 (SslVersion per Protocol) equals the harness table;
* the panic Locations name `native-tls/src/imp/openssl.rs` and `openssl-sys/src/lib.rs` with the same line and column
  (openssl-sys 0.9.107 and 0.9.109 have `INIT.call_once` at lib.rs line 145; 0.9.118 has it at line 180).

Observations
------------

* The body references only OpenSSL calls through the GOT and `_Unwind_Resume`; it has no `log` call and no panic call.
* The X509 clone in the root-certificate loop calls `X509_up_ref` without checking the result, as openssl 0.10.72
  does (`X509Ref::to_owned`); later openssl versions assert on it.

Inferences
----------

* The node links native-tls 0.2.12. This body does not tell the openssl releases apart: the first build used openssl
  0.10.73 and openssl-sys 0.9.109; openssl 0.10.72 and openssl-sys 0.9.107, which replaced them under
  `src/hl-node/vendor/` in commit 8563de05c9, compile to the same bytes. The harness uses the vendored crates through
  `[patch.crates-io]`.
* The node's `log` crate removes `debug!` at compile time (a `release_max_level_*` feature at `info` or lower). The harness
  uses `release_max_level_off`; the body cannot tell the levels below `debug` apart. `control.sh` builds the harness
  with and without the feature (its output is in offline.log).
* This is upstream code (native-tls), registered under foundation with `dependency: vendored-crates`; not
  first-party credit.

Build device
------------

`harness/` is the RE-002-node115-p19-native-tls-once harness (rustc 1.95.0, opt-level 3, ThinLTO, overflow checks,
tikv-jemallocator 0.6.0; a binary that calls `TlsConnector::new` and `TlsConnector::builder().build()`) with openssl
pinned to 0.10.72, the vendored crates patched in and `log` with `release_max_level_off`. `verify.py` remaps the vendor
paths to the #115 `z_vendor` prefix with `--remap-path-prefix` so the Location file strings compare.

Reproduce
---------

    python3 research/work-items/RE-002-node115-p19-native-tls-connector/verify.py
    sh research/work-items/RE-002-node115-p19-native-tls-connector/control.sh

`verify.py --write` regenerates `records.json` and `body.bin` from a fresh build.
