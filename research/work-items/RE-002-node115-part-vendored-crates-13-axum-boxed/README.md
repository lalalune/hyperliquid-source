# RE-002 part vendored-crates-13: evm-rpc Response<String> to axum Response helper (0x2a5ec30)

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11389 (part vendored-crates-p13; allocated to this part by address, attributed to `evm-rpc`).
- Result: 1 complete FDE that had no window, `0x2a5ec30` (245 bytes, 210 raw-equal, 9 relocation fields masked,
  0 differences outside them), component `evm-rpc`, no dependency tag. Shard `research/byte-windows/fp-vendored-crates-p13.json`.

## What the window is

A function that takes an `http::Response<String>` and returns `axum::response::Response`: it copies the 0x70-byte
`Parts`, unwraps the `Option` of `axum_core::body::try_downcast` (panic location `z_vendor/axum-core/src/body.rs:32`),
boxes the 24-byte `MapErr<String, _>` body (`malloc(0x18)`) and stores the vtable pointer of the boxed body.

Source (harness `n/src/bxd.rs`, `via_parts`):

```rust
let (p, b) = r.into_parts();
Response::from_parts(p, axum::body::boxed(b))
```

Observations (offline.log):
- Two builds at codegen-units 16 (ax-2, ax-3) select the same body; every byte outside the 9 relocation fields equals
  node #115. The relocation targets in the harness object are `_rjem_malloc`, two anonymous `.data.rel.ro` constants
  (inferred: the boxed body's vtable and the axum-core panic location), `handle_alloc_error`, `core::option::unwrap_failed`,
  `_rjem_sdallocx`, `drop_in_place::<http::response::Parts>`, `_Unwind_Resume` and `panic_in_cleanup`.
- Negative results in the same build: `r.map(axum::body::boxed)`, `r.map(|b| boxed(b))` and
  `IntoResponse::into_response(r)` compile to one other 245-byte body that differs in 10 bytes: it loads the String
  pointer into r12 after the 16-byte copy instead of before it. These lines come from a scratch comparer and are a raw
  record only; the packet's own check is `census.py`.
- Harness: the [hyper-conn-map](../RE-002-node115-part-vendored-crates-13-hyper-conn-map/README.md) harness
  (axum 0.6.20, axum-core 0.3.4, http 0.2.12, tokio 1.53.1, jemalloc) plus `n/src/bxd.rs` and one line in `app/src/main.rs`
  (`diff -r` in the log). `census.py` differs from that packet's copy in two places: packet.json `first_party` names the
  one harness symbol that stands in for a first-party node function, and a window whose attribute sets
  `dependency` to null carries no dependency tag.

Inferences, not proved:
- Owner: the only caller is 0x2e3dfe7 in the 8,611-byte function 0x2e3cb60, whose one panic location is
  `evm_rpc/src/method_router.rs:96`. No axum 0.6.20 or axum-core 0.3.4 library function has this into_parts and
  from_parts shape, so the helper is taken to be evm-rpc code; its name in the node is not known. The body type
  being `String` is inferred from the 24-byte body with the capacity niche and from the match; any 24-byte body with
  the same drop would give the same bytes.

Not done: relocation destinations are masked, not resolved.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-axum-boxed/census.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-axum-boxed/census.py --build OUT
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-axum-boxed/census.py --write OUT1 OUT2
python3 tools/run_tests.py --only tests/test_part_vendored_crates_13_axum_boxed_115.py
```

The first command verifies the stored records against the capture. `--build` needs network access to crates.io
(cargo fetch) and an empty OUT directory.
