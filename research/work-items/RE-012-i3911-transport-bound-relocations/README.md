# RE-012 (#3911): Node #115 `transport` Bound Relocation Placements

- **Component ID**: `transport` (Issue #3911 — Network utilities, gossip, and TCP framing)
- **Target release / artifact**: Linux x86-64 node #115, `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Claim status**:
  - **Observation**: Independent relocation placement across **61** `transport`-component dependency/sysroot byte-windows (`54` `sysroot-crate rebuild`, `7` `published-crate rebuild`; `16,358` bytes total) registered in `research/byte-windows.json` across **13** committed `RE-012-node115-*` packets achieves **100.00% byte-for-byte raw equality** (`61 / 61` windows, `16,358 / 16,358` bytes, `386 / 386` relocations placed, `0` surviving relocations, `0` mismatches, **+1,396** raw-equal bytes on `totals["node115"]`). Strictly disjoint from `RE-012-i3911-transport-fp-relocations` and `RE-012-i3911-transport-fp-relocations-wave3`.
  - **Inference**: Each window's target/operand/TLS displacement is derived deterministically from the committed `references` / `bindings` already verified in its source packet's `records.json` without reading target `.text` bytes during placement.
  - **Unresolved**: Two RE-012 windows carrying linker relaxations outside the 4-byte relocation slot (`node115-receive-select-2ce0de0` `348 B` TLS relaxation; `node115-ip-config-50f06e0` `103 B` GOTPCREL relaxation) are honestly excluded. First-party `transport` windows and `transport` `identity` gate closure remain tracked separately (`identity` remains `false`).
- **Scope included**: All 61 bound `RE-012-node115-*` `transport` windows across 13 source packets, exact reversibility proofs, four mandatory negative controls, and staged `byte_progress.load_coverage` verification.
- **Scope excluded**: Full `transport` `identity` gate; `research/byte-windows.json` edits; captured binary execution.

## Source Packets Covered (13 packets, 61 windows, 16,358 B)

| Source Packet | Windows | Bytes |
| --- | ---: | ---: |
| `RE-012-node115-ip-prune` | 12 | 10,645 |
| `RE-012-node115-frame-read` | 12 | 2,172 |
| `RE-012-node115-chunk-write` | 9 | 1,151 |
| `RE-012-node115-registry-keys` | 8 | 572 |
| `RE-012-node115-async-greeting` | 5 | 329 |
| `RE-012-node115-tcp-reports` | 2 | 722 |
| `RE-012-node115-greeting-write` | 2 | 301 |
| `RE-012-node115-tcp-client` | 2 | 161 |
| `RE-012-node115-ip-config-file` | 2 | 78 |
| `RE-012-node115-lock-profiles` | 2 | 39 |
| `RE-012-node115-rate-config` | 3 | 39 |
| `RE-012-node115-ip-admission` | 1 | 129 |
| `RE-012-node115-listener-retry` | 1 | 20 |
| **Total** | **61** | **16,358** |

## Reproduce

- **Working directory**: repository root
- **Platform**: Linux x86-64
- **Toolchain**: Python 3 (`tools/byte_progress.py`, `tools/elf_index.py`), offline read-only access to `artifacts/node/115/hl-node`
- **Side effects**: Read-only on committed artifacts; `--stage-check` writes and deletes a temporary JSON file under ignored `work/i3911/`.

```bash
(cd research/work-items/RE-012-i3911-transport-bound-relocations && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i3911-transport-bound-relocations/rebuild.py --check --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_transport_i3911_bound_relocations_115.py
```

## Evidence & Negative Controls

- **Committed raw artifacts**: [`placed.bin`](placed.bin) (`16,358` bytes, SHA-256 `329bfe3faffbe5f3066f6f39c3cbc100ebe9b8a0341027d141a1bd8862e4cef4`), [`comparison.json`](comparison.json), [`rebuild.py`](rebuild.py), and [`MANIFEST.sha256`](MANIFEST.sha256).
- **Controls verified in `tests/test_transport_i3911_bound_relocations_115.py`**:
  - **Reversibility (61/61)**: Zeroing all 386 placed 4-byte fields recovers the exact `prior_source_body_sha256` of every window.
  - **+8-byte relocation shift control (386/386)**: Shifting every bound target/operand/TLS value by `+8` bytes fails against target `.text`.
  - **+4-byte window start shift control (61/61)**: Comparing each placed body against `target[start + 4 .. end + 4]` fails.
  - **1-bit corruption control (61/61)**: Flipping bit 0 of the first placed displacement fails `byte_progress.compare(..., [])["raw_equal"]`.
- **Gate request**: None (`identity` remains `false`).
