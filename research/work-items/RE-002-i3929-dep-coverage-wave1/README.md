# RE-002-i3929-dep-coverage-wave1

- **Issue**: `#3929` (Node #115 acceptance audit: uncompared pure-vendor `.text` FDE coverage — Wave 1)
- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked --target x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator = "=0.6.0"`
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"`, `window_prefix = "node115-i3929-dw1-"` (**0** first-party credit, **0** `drop_in_place` glue, **0** `core`/`alloc`/`std` sysroot attribution, **0** gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` multi-member workspace harness (`lib_rmp` + `bin_rmp` + `bin_ps`) exercising unmodified crates.io `rmp-serde 1.3.0`, `rmp 0.8.14`, `serde 1.0.229`, `serde_core 1.0.229`, `serde_json 1.0.154` (`features = ["raw_value", "preserve_order"]`), `primitive-types 0.12.2`, and `memchr 2.8.4` across:

1. `rmp_serde::decode::Deserializer::any_inner` & `any_num` for 2-tuple / 3-tuple / array / `VStrBytes` / `TaggedContentVisitor` monomorphizations (`lib_rmp` + `bin_rmp`).
2. `serde::private::de::content::ContentDeserializer`, `TaggedContentVisitor`, `AdjacentlyTaggedEnumVariantSeed`, and `serde_core::de::Visitor` monomorphizations (`lib_rmp` + `bin_rmp`).
3. `serde_core::ser::Serializer::collect_seq` with `serde_json::ser::PrettyFormatter` over single-caller opaque `(K, V)` `PairStore` layouts (`bin_ps`).

| Metric | Value |
| --- | ---: |
| New unmatched pure-vendor FDEs (complete `.eh_frame` `.text` FDEs) | **122** |
| Total bytes | **207,802 B** (+0.2482% of 83,719,936 B `.text`) |
| Raw-equal bytes (unmasked) | **195,279 B** (93.97%) |
| Unique compiled templates (`bodies.bin`) | **34** (`SHA-256 5a3dc78f7808d38ee3265587ec2aca3e5e99a372041d3003d8c12873f08d82c1`) |
| Direct `.data.rel.ro` `core::panic::Location`-proven FDEs | **95** |
| Rejected first-party `Location` xrefs | **0** |
| Overlaps with sharded `research/byte-windows/*.json` / sibling packets / internal | **0 / 0 / 0** |

### Per-crate breakdown

| Crate (locked version) | License | Matched FDEs | Bytes |
| --- | --- | ---: | ---: |
| `rmp-serde 1.3.0` | MIT | 73 | 151,362 |
| `serde 1.0.229` | MIT OR Apache-2.0 | 5 | 4,149 |
| `serde_core 1.0.229` | MIT OR Apache-2.0 | 44 | 52,291 |
| **Total** | Permissive | **122** | **207,802** |

## Controls & limits

- Every `.rs` source uses `#![forbid(unsafe_code)]`; all locked crate licenses are verified permissive in [licenses.json](licenses.json).
- `census.py` uses sharded `byte_progress.load_registry(ROOT)` and checks zero overlap against both `research/byte-windows/*.json` and all sibling packets under `research/work-items/`.
- Negative and corruption controls verified in [tests/test_audit_i3929_dep_coverage_wave1_115.py](../../../tests/test_audit_i3929_dep_coverage_wave1_115.py):
  - Manifest integrity (`MANIFEST.sha256`), `#![forbid(unsafe_code)]`, zero `drop_in_place` / sysroot / harness symbol leaks.
  - Flipping any unmasked byte fails `tools/byte_progress.compare`.
  - Truncating FDE extent fails exact `.eh_frame` boundary verification.
  - Injecting a synthetic first-party `/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42` `core::panic::Location` causes `check_location_proof` to reject the candidate.
- Limits: Matched bodies are monomorphizations over stand-in harness types; they prove unmodified vendored dependency codegen at these complete FDEs and do not claim first-party caller reconstruction or resolve remaining unplaced relocations. No captured binary was executed.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-dep-coverage-wave1
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O "$p/census.py" --verify
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_audit_i3929_dep_coverage_wave1_115.py
```
