# RE-002 · openssl `ssl::bio::new` third copy in node #115 (#3922)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

One uncompared `.text` FDE from the evm-rpc p01 part list now has a same-length compiled comparison
window: `0x2a0cee0`, 948 B, equal outside relocation fields (738 B raw-equal), compiled from source as
`openssl::ssl::bio::new::<tokio_native_tls::AllowStd<tokio::net::TcpStream>>` (openssl 0.10.73).

The part list had it under evm-rpc by address proximity. It is not evm-rpc code. The function calls
`BIO_meth_new(.., "rust")`, the six `BIO_meth_set_*` imports with the bio callbacks at `0x2a0d2a0`,
`0x2a0d3c0`, `0x2a0d3f0`, `0x2a0d5d0`, `0x2a0d770` (already registered, openssl), then `BIO_new`,
`BIO_set_data`, `BIO_set_init`. Its only caller is `Ssl::connect` at `0x2330280` (registered, openssl),
reached from `ConnectConfiguration::connect` `0x2cd83b0`, the tokio-native-tls handshake and hyper-tls
`HttpsConnector::call` (`0x294f1a0`). Attribution: `dependency = "vendored-crates"` (openssl 0.10.73,
Apache-2.0), `component = "foundation"`, the same as its callbacks. Upstream code, no first-party
credit, no gate change.

## What the build shows (observation)

* The node has three `bio::new` copies. `0x14e2c70` and `0x17425d0` are 831 B (already registered,
  RE-002-node115-rust-tls-runtime-census). `0x2a0cee0` is 948 B: the same function with
  `<PollEvented<mio::net::TcpStream> as Drop>::drop` inlined into its error paths (direct call to
  `Handle::deregister_source` `0x2a00a30`, tokio 1.53 handle offsets 0x160/0x240, then `close`).
* The harness is the `RE-002-i3929-p01-openssl-bio` harness unchanged except one profile override:
  `[profile.release.package.hl_hf_probe] codegen-units = 17`. With the default 16 units the
  harness emits only the 831 B form (calls `PollEvented::drop` out of line); offline.log has this
  negative control. A scratch sweep of 2, 3, 4 to 15 and 32 units also gave 831 B (11 units gave a
  763 B form); 1 unit inlines `bio::new` into its caller. Only that scratch sweep is not in offline.log.
* Reference status (census.json): 22 callee-equal, 19 import-equal, 2 data-equal, the panic
  Location equal below the crate path. 5 references are `callee-differs`: `bwrite`, `bread`,
  `deregister_source` and twice the `StreamState` drop glue; the harness compiles those callees with
  other bodies than the node copies they point to, so this window is a compiled match with differing
  callees, not a relocation-qualified one. jemalloc and `_Unwind_Resume` are not in the build objects.

## Inference and limits

* The 16 vs 17 unit result is a codegen-unit partition effect: #115 has `bio::new` and
  `PollEvented::drop` in one unit while `Ssl::connect` is in another. The unit count of the node crate
  that instantiated it is not known; 17 is a harness device, not a recovered build setting.
* The two 831 B copies are not changed by this packet.

## Reproduce

    cd research/work-items/RE-002-i3922-openssl-bio-new/harness
    bash setup.sh
    CARGO_TARGET_DIR=$TGT RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    cd .. && python3 match.py --generate $TGT/release/deps --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-002-i3922-openssl-bio-new

setup.sh needs the crates of `RE-002-i3929-hyper-fork-tls-tracing-log-census` in the cargo cache
(it runs `cargo fetch --locked` there). All numbers are in [offline.log](offline.log).
