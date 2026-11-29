# RE-002: Node #115 `rmp-serde 1.3.0` `decode::any_num` Dual-Authenticated ThinLTO Census

## Scope & Attribution

- **Target binary**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Source provenance**: Unmodified crates.io **`rmp-serde = "=1.3.0"`** (`MIT`, see `licenses.json`) compiled in a workspace `.rlib` + `bin` layout (`harness/`) with `rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `serde = "=1.0.229"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, `--offline --locked`.
- **Attribution**: Strictly `vendored-crates:rmp-serde`, `component: "foundation"`, `source_kind: "published-crate rebuild"`, **zero first-party reconstruction credit**, zero `research/progress.json` gate changes.
- **Window prefix**: `node115-rmp-anynum-` (consolidation-ready; does not edit `research/byte-windows.json`).

## Why Workspace `.rlib` + `bin` ThinLTO Matches Node #115

In single-crate binary harnesses, `rustc` marks `serde_core::de::Visitor::visit_*` internal within the binary crate so ThinLTO tail-calls `visit_*` (`jmp visit_*`, emitting ~589 B `any_num`). In Hyperliquid's real multi-crate workspace (library `.rlib` crates linked into `hl-node` with `lto = "thin"`), cross-crate linkage prevents tail-call conversion on `sret` `Visitor::visit_*` calls while `opt-level = 3` tail-duplicates the `mov %rbx, %rax; pop %rbx; ret` epilogue — reproducing node #115's exact `626–1,025 B` `rmp_serde::decode::any_num` FDEs (`93.26%` raw-equal bytes!).

## Results

- **Matched FDEs**: **`1,117`** complete `.eh_frame` `.text` FDEs (`0` overlaps internally, vs live `research/byte-windows.json`, and vs all committed sibling work-item packets including `RE-002-node115-serde-core-visitor-layouts-census` and `RE-001-node115-first-party-debug-wave1-census`).
- **Matched `.text` bytes**: **`792,921 B`** (`+0.94711%` of node #115's `83,719,936 B` `.text`).
- **Raw-equal bytes**: **`739,465 / 792,921 B` (`93.26%`)**, `0` non-relocation mismatches, `0` relaxations via `tools/byte_progress.compare`.
- **Deduplicated `bodies.bin`**: `39,741 B` across `56` unique compiled `rmp_serde::decode::any_num` templates.

## Airtight Dual-Relocation ELF Proof

Every admitted window satisfies ALL gates enforced by `census.py --verify`:
1. **Symbol gate**: Defining symbol strictly `_ZN9rmp_serde6decode7any_num*` (zero harness tokens, zero `drop_in_place` glue).
2. **Extent & mask gate**: Complete `.eh_frame` `.text` FDE, `length >= 200 B`, `unmasked_bytes >= 150 B`, `masked_bytes * 2 <= length`, `100%` relocation-qualified under `tools/byte_progress.compare`.
3. **PC32 `.rodata` jump-table gate**: The `.rodata` PC32 relocation resolves to a 33-entry (`0xc0..=0xe0` MessagePack marker switch) 32-bit relative jump table whose every entry lands strictly inside `[start, end)` with `>= 10` distinct targets.
4. **PLT32 callee gate (zero unverified callees)**: Every PLT32 `call`/`jmp` relocation inside the FDE targets strictly either an independently authenticated `serde_core 1.0.229` `Visitor::visit_*` FDE (`>= 5` calls per window, drawn from `RE-002-node115-serde-core-visitor-defaults-census` and `RE-002-node115-serde-core-visitor-layouts-census`) or an independently authenticated `154 B` `<rmp_serde::decode::Error as serde_core::de::Error>::custom` FDE.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-num-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-num-census/census.py --verify --rebuild
(cd research/work-items/RE-002-node115-rmp-serde-any-num-census && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rmp_serde_any_num_census_115 -v
```
