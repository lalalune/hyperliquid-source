# RE-001 · Duplicate-Key `IndexMap` Sequence Visitors (`foundation` Wave 1)

Linux x86-64 node `#115`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Clean-room `rustc 1.95.0` offline rebuild (`opt-level = 3`, `lto = "thin"`,
`overflow-checks = true`, `tikv-jemallocator 0.6.0`, `indexmap 2.7.1`,
`hashbrown 0.15.2` with `allocator-api2` zero-size dealloc check and
`inline-more`, `serde_json 1.0.154` with `raw_value` + `unbounded_depth`,
`rmp-serde 1.3.0`, and clean-room `FxHasher210` with `K = 0xf1357aea2e62a9c5`,
`ROTATE = 20`) targeting first-party `foundation` duplicate-rejecting
`IndexMap` sequence deserializers (`MapVisitor::visit_seq`, returning
`Error::custom(String::from("duplicate key"))` with `cautious_cap::<(K, V)>`
preallocation) plus their associated `serde_json` / `rmp_serde` / `indexmap` /
`core` / `std` monomorphizations.

## Comparison

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| `foundation` (first-party `MapVisitor::visit_seq`) | 43 | 33,288 | 29,381 |
| `vendored-crates` | 90 | 21,724 | 18,807 |
| `rust-core` | 65 | 1,799 | 1,447 |
| `rust-std` | 3 | 114 | 94 |
| **Total** | **201** | **56,925** | **49,729** |

## Evidence and Limits

- Every registered window matches an exact `#115` `.eh_frame` FDE start and
  length (`0` extent mismatches), passes `tools/byte_progress.py::compare()`
  with `0` non-relocation byte differences (including psABI `gottpoff-ie-le`
  TLS relaxation on `RandomState::new()`), and verifies every direct `E8`/`E9`
  call/jump destination resolves to a `#115` `.eh_frame` FDE start or `.plt`
  stub.
- Only `MapVisitor::visit_seq` bodies containing the `#115` inline
  `"duplicate key"` literal are credited as first-party `foundation`. All
  library/sysroot bodies are tagged under their respective dependency buckets.
- `harness/Cargo.lock` contains `0` external `registry+` entries and compiles
  under an empty `CARGO_HOME` with `--offline --locked`.
- Stand-in value/key types reproduce ABI/layout equivalence only; no progress
  gate is changed.

## Replay

```sh
p=research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_HOME=$(mktemp -d) RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
  --release --offline --locked --manifest-path "$p/harness/Cargo.toml" \
  --target-dir work/target-alt-dupkey-w1
python3 "$p/verify.py" --self-test --rebuild work/target-alt-dupkey-w1/release/deps
python3 -B -m unittest -v tests/test_alt_indexmap_dupkey_visitors_115.py
```
