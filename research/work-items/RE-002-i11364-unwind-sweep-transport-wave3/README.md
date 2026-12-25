# RE-002 #11364 / #3911 · Transport unwind sweep, wave 3 (36 windows)

- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically, never executed.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, offline `--locked`, `-Csave-temps` / relocatable object ingestion.
- **Scope**: Node #115 first-party `transport` (`#3911`, `dependency == false`) code windows lacking an `equal` unwind verdict in prior committed `#11364` ledgers (`75` open + `7` padding at `3fc08c530c`). No byte window and no acceptance gate changes.

## Question

Do the relocatable objects compiled by the 19 owning transport packets below carry the exact `.eh_frame` FDE and `.gcc_except_table` LSDA records of node #115 for the 36 first-party transport windows they reproduce?

## Method

`verify.py` reuses the object reader, relocation-qualified code binding, and `#115` `.eh_frame`/LSDA comparator of [RE-002-i11364-unwind-sweep-transport](../RE-002-i11364-unwind-sweep-transport/README.md) (`tools/unwind_compare_115.py` and `tools/unwind_registry.py`), with an idempotent `committed_prior` that excludes this packet's own `results.tsv`. `--sweep --report` builds all 19 owning transport packets offline (`RE-006-i3911-transport-dec24-*`, `maybe_block_in_place` waves 1–3 including all four wave 3 `cfg` shapes, `whole-transport-proof` `owned-lock`, `wire-signature-bincode-encoders`, `tcp-greeting-writer`, `lock-drop` with `-Csave-temps`, and seven Cargo harnesses), binds functions strictly by code equality outside relocation fields, and records every new or improved `transport` unwind verdict.

## Result

(`summary.json`, `results.tsv`, `records.jsonl`, `harnesses.tsv`, [offline.log](offline.log))

- **19/19** owning harnesses built offline with `0` build failures.
- **36** first-party `transport` windows verified against node #115 (`2,740 B` FDE + `2,872 B` LSDA = **`5,612 B`** total unwind data; `0` call-site or CFA disagreements):
  - `open.equal`: **34 windows** (`2,612 B` FDE, `2,806 B` LSDA)
  - `improved.equal`: **1 window** (`0x567bc40`, `padding -> equal`, `68 B` FDE, `41 B` LSDA)
  - `open.padding`: **1 window** (`0x4771f70`, `60 B` FDE, `25 B` LSDA; trailing `DW_CFA_nop` padding only, compiled CFA kept in `records.jsonl`)

First-party `transport` unwind coverage (`RE-002-i11364-unwind-sweep-transport/coverage.py`, `243` windows):

| Best verdict | Before wave 3 | After wave 3 |
| --- | ---: | ---: |
| `equal` | 161 | 196 |
| `padding` | 7 | 7 |
| `none` (no verdict) | 75 | 40 |
| **Total first-party `transport`** | **243** | **243** |

## Observations, inferences, unknowns

- Observation: All 35 `equal` rows match node #115's CIE, CFA program, personality, and LSDA call-site table byte-for-byte after binding their compiled code outside relocations. Row `0x4771f70` (`open.padding`) differs only in trailing `DW_CFA_nop` padding.
- Observation: All 6 fail-closed negative controls in `verify.py` (altered equal digest, equal relabelled padding, prior already equal, dropped row, duplicate row, differing window claimed equal) are rejected.
- Unknown: 40 first-party `transport` windows remain without an unwind verdict (mostly relocation-filled/exact-copy windows whose underlying harnesses require separate build recipes, plus `RE-012-i3911-lz4-decoder` and `RE-002-node115-tcp-traffic-order-link`). `transport` `identity` gate remains `false`.

## Reproduce

```bash
P=research/work-items/RE-002-i11364-unwind-sweep-transport-wave3
(cd "$P" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -O "$P/verify.py"
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_unwind_sweep_transport_wave3_3911_115.py
```

Full offline rebuild from source (`rustc 1.95.0`):

```bash
CARGO_BUILD_JOBS=8 UNWIND_SWEEP_WORK=/path/to/scratch python3 -B "$P/verify.py" --sweep --report
```
