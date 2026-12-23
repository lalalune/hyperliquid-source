# RE-002 part vendored-crates-13: hyper 0.14.16 client connection drop and hyper date-cache accessor

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11389 (part vendored-crates-p13).
- Result: 2 complete FDEs that had no window (853 bytes, 699 raw-equal, 2 compiled shapes), relocation-qualified,
  dependency `vendored-crates`. Neither extent is on the vendored-crates-p13 list: 0x15bc820 is on foundation-p05's
  list and 0x2e6def0 on foundation-p01's; both came out of this part's hyper client harness.

## What the windows are

| start | bytes | raw-equal | symbol in the harness |
|---|---|---|---|
| `0x15bc820` | 792 | 652 | `drop_in_place<futures_util::future::try_future::into_future::IntoFuture<hyper::client::conn::Connection<hyper_tls::stream::MaybeHttpsStream<TcpStream>, hyper::body::Body>>>` |
| `0x2e6def0` | 61 | 47 | `core::ops::function::FnOnce::call_once`: the lazy thread-local accessor of `hyper::common::date::CACHED` |

Observations (offline.log):
- The harness is the one of RE-002-node115-part-vendored-crates-13-hyper-client-map (hyper 0.14.16 client with
  hyper-tls 0.5.0, axum 0.6.20 server on hyper 0.14.29, tokio 1.53.1, jemalloc), with one change: the hyper 0.14.16
  path copy is built with features `["full"]` instead of client/http1/http2/tcp/runtime. With the smaller feature
  set the client `Conn` lacks the server-side fields and the connection drop does not reach the node layout.
- Two independent builds select the same bodies from the codegen-units 16 build. All bytes outside the
  relocation fields are equal (40 fields in 0x15bc820, 4 in 0x2e6def0).
- 0x15bc820: the harness relocations name the h1 `Conn` parts (`State`, `WriteBuf`, `VecDeque` read buffer,
  `BytesMut`), the dispatch `Receiver`/`Callback`, `Option<body::Sender>`, the h2 `SendRequest` and
  `MaybeHttpsStream` drops, `Arc::drop_slow` and `_rjem_sdallocx`.
- 0x2e6def0: in the harness the two TLS fields (R_X86_64_TPOFF32) name `hyper::common::date::CACHED` (value at +0,
  state byte at +0x40) and the call goes to `std::sys::thread_local::native::lazy::Storage::get_or_init_slow`.
  In #115 the fields hold fs:-0x570 and fs:-0x530 (the same 0x40 distance) and the call goes to 0x2e712b0.
  RE-001 owners.tsv gives `crate:hyper` (rule callers-dependency) for this extent. Its registry row therefore carries dependency
  `vendored-crates` and a label naming the hyper thread local (`attribute` in packet.json), not `rust-std`.

Not checked: relocation destinations are masked, not resolved; the TLS offset -0x570 and the callee 0x2e712b0
are not shown to be the CACHED slot and `get_or_init_slow`. Whether 0x2e6def0 comes from the hyper 0.14.16 or the
0.14.29 copy in #115 is not established (both carry the same `CACHED` thread local). The census only keeps the
extents listed in `packet.json` (`only`).

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-proto-drop/census.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-proto-drop/census.py --build OUT
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-hyper-proto-drop/census.py --write OUT1 OUT2
python3 tools/run_tests.py --only tests/test_part_vendored_crates_13_hyper_proto_drop_115.py
```

The first command verifies the stored records against the capture. `--build` needs network access to crates.io
(cargo fetch) and an empty OUT directory.
