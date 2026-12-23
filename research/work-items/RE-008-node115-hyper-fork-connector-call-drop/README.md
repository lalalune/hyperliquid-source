# RE-008 · hyper fork: drop glue of the HttpConnector::call future (three copies)

- **Issue**: #11390 (small dependencies: settles the three core rows 0x15a9c50, 0x174d9c0, 0x2aa31b0 listed under
  "Remaining work"). **Target**: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source build**: rustc 1.95.0, `cargo build --release --locked`, ThinLTO, overflow checks, tikv-jemallocator 0.6.0,
  `RUSTFLAGS=-Csave-temps`. [harness/](harness/) is the RE-002-i3929-p01-hyper-fork-client probe with three changes:
  plain-HTTP client and HTTP/2 server sources (from RE-002-i3929-hyper-fork-tracing-log-census), no hyper `stream`
  feature, and [harness/hyper-fork.patch](harness/hyper-fork.patch) against crates.io hyper 0.14.16. That patch is the
  p01 hyper-fork.patch plus RE-002-i3929-p01-hyper-fork-near/field-order.patch, with one more edit: `call_async`
  builds `dst_url` right before `ConnectingTcp::new`, after DNS resolution, instead of before `get_host_port`.
- **Credit**: dependency windows (`vendored-crates`, the z_forks hyper fork). Component `foundation`. No first-party
  credit and no gate change.
- **Claim status**: observation for the byte comparisons and the control; inference for the fork's source order.

## Result

| Start | Bytes | State | Equal non-reloc. B | Raw-equal B | Only caller |
|---|---:|---|---:|---:|---|
| `0x15a9c50` | 257 | relocation-qualified match | 209/209 | 217 | 0x15d0660 (differing-callee copy of HttpsConnector::call) |
| `0x174d9c0` | 257 | relocation-qualified match | 209/209 | 217 | 0x16d7df0 (hyper-tls 0.5.0 HttpsConnector::call) |
| `0x2aa31b0` | 257 | relocation-qualified match | 209/209 | 217 | 0x294f1a0 (hyper-tls 0.5.0 HttpsConnector::call) |

All three are the same compiled body: `drop_in_place` of the `<HttpConnector as Service<Uri>>::call` future, with
the `HttpConnector::call_async` future drop inlined. Each of the 12 relocation fields per copy decodes to the
expected node 115 destination (`drop_in_place<http::Uri>`, the DNS `resolve<GaiResolver>` future drop, the
`ConnectingTcp::connect` future drop, `Arc::drop_slow`, `panic_in_cleanup`, `_Unwind_Resume`); see
[offline.log](offline.log). The windows replace the census rows `node115-i3929-hse-15a9c50`, `-174d9c0` and
`-2aa31b0` (unmatched same-extent candidates, 215/257 raw-equal against an unforked hyper build). Each old row is
kept as `prior_candidate` of its replacement, so no extent is counted twice. Newly matched: 3 windows, 771 B. These
extents were already registered (as unmatched candidates), so no new extent is added.

## What decides the match (observation)

- Field layout: outer future state byte at +0xe98, `Arc<Config>` at +0x58, inner `call_async` future at +0x60
  with its state at +0x122, `dst: Uri` at +0xc0 and the awaited future at +0x128 for both await points (state 3 DNS
  resolve, state 4 `ConnectingTcp::connect`).
- With the p01 fork order (`let dst_url = dst.to_string()` before `get_host_port`), `dst_url` is live across the
  DNS await: the inner future gets a String at +0x128 with a drop flag at +0x123, the connect future moves to +0x140,
  and the inner drop stays out of line (outer drop 158 B, inner 212 B, at probe codegen-units 1, 2, 3, 4, 6, 8, 12, 16).
  The node 115 body has no such String, so the fork builds `dst_url` after resolution.
- Control (`verify.py --controls`): restoring the p01 order loses all three matches (0/3).
- Not isolated: whether the source swap and the dropped `stream` feature are needed. Only the `dst_url` order was
  tested by a control.

## Reproduce

```
python3 -B research/work-items/RE-008-node115-hyper-fork-connector-call-drop/verify.py            (committed bodies vs node 115)
python3 -B research/work-items/RE-008-node115-hyper-fork-connector-call-drop/verify.py --build    (rebuild, same bodies)
python3 -B research/work-items/RE-008-node115-hyper-fork-connector-call-drop/verify.py --controls (control breaks 3/3)
python3 tools/run_tests.py --only tests/test_node115_hyper_fork_connector_call_drop_115.py
```

`verify.py` fetches crates.io sources with `cargo fetch --locked` on the RE-002-i3929-hyper-fork-tls-tracing-log-census
harness, copies hyper 0.14.16 and hyper-tls 0.5.0 into a temporary copy of harness/, and applies hyper-fork.patch.
The captured ELF is only read, never executed. bodies.bin holds the harness body with every relocation field zeroed.
