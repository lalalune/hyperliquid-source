# RE-001: Node #115 `vaults` Remaining Relocation Placement (Wave 2)

- **Component ID**: `vaults` (Issue #3925 — Vaults and subaccounts)
- **Target release / artifact**: Linux x86-64 node #115, `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Claim status**:
  - **Observation**: Zero-peeking relocation placement against 20 remaining masked `vaults` windows from `research/byte-windows.json` upgrades **16/20 windows (`6,092 B`)**, turning **4 windows (`920 B`)** into **100% raw-equal** (`relocations: null`) and placing **69/69** proposed 4-byte PC-relative displacements (`0` rejected, `+253` raw-equal bytes).
  - **Inference**: Oracle symbol/witness roles derived from pure ELF `.dynsym`/`.rela.dyn`/`.got`, blind unique `.rodata` literals, and strictly held-out non-`vaults` (`component != "vaults"`) crate-banded peers.
  - **Unresolved**: Remaining unplaced relocations in the 12 partially-placed upgraded windows and 4 untouched masked windows (such as multi-copy `.rodata` strings and component-internal callees without non-`vaults` witnesses), plus full-scope `vaults` `identity` gate closure (`identity` remains `false`).
- **Scope included**: Independent zero-peeking relocation placement, reversibility proofs, shift/corruption negative controls, and staged `byte_progress.load_coverage` verification for the 20 remaining pre-Batch-2 masked `vaults` windows.
- **Scope excluded**: Full `vaults` `identity` gate; any direct reading of target `vaults` `.text` displacements during oracle construction; execution of captured binaries.

## Reproduce

- **Working directory**: repository root
- **Platform**: Linux x86-64
- **Toolchain**: Python 3 (`tools/byte_progress.py`, `tools/elf_index.py`), offline read-only access to `artifacts/node/115/hl-node`
- **Side effects**: Read-only on committed artifacts; `--stage-check` writes and deletes a temporary JSON file under ignored `work/i3925/`.

```bash
(cd research/work-items/RE-001-i3925-vaults-remaining-relocations && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-001-i3925-vaults-remaining-relocations/rebuild.py --check --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v tests/test_vaults_i3925_remaining_relocations_115.py
```

## Evidence

- **Coordinate system**: ELF virtual addresses in `.text`, `.rodata`, `.data.rel.ro`, `.got`, `.dynsym`, and `.rela.dyn`.
- **Phase 2 zero-peeking oracles** (frozen before reading any target `vaults` `.text` displacement bytes):
  1. Pure ELF `.dynsym` (`memcpy` `GLOB_DAT` at `0x64df508`) and `.rela.dyn` `.got` inversions from matched non-`vaults` sysroot/vendor windows (`serde_json::Error::syntax`, `core::panicking::panic`, `overflow_panic::add`, `overflow_panic::sub`, `panic_bounds_check`, `debug_struct_field4_finish`, `DebugStruct::field`).
  2. Held-out non-`vaults` (`component != "vaults"`) crate-banded witnesses (`nv_w3_unknown_field`, `nv_do_reserve_and_handle`, `nv_ser3_serialize_key`, `nv_ser4_compound_end`).
  3. Blind unique `.rodata` literals (`count == 1` across `.rodata`: `createTimeMillis`, `isClosed`, `lockedUntilTimestamp`, `max_n_depositors`).
- **Committed raw artifacts**: [`placed.bin`](placed.bin) (SHA-256 `5b5a4367ddbb18140bc857f44530cf105f59c1bac612ae710e7469a6da47b037`), [`rejected.bin`](rejected.bin) (0 bytes, SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`), [`comparison.json`](comparison.json), [`offline.log`](offline.log), and [`rebuild.py`](rebuild.py).

## Implementation and comparison

- **Comparison rule**: Every placed window starts from its archived `rustc +1.95.0` clean-room object bytes in `research/byte-windows.json` (`prior_source_body_sha256`), encodes only the 4-byte little-endian PC-relative displacement for accepted oracle slots, and verifies `byte_progress.compare` under surviving relocations (or `relocations: null` for the 4 full raw-equal windows).
- **Negative & corruption controls**:
  - **Reversibility (16/16)**: Zeroing all placed 4-byte fields recovers the exact `prior_source_body_sha256` of every upgraded window.
  - **+8-byte shift control (69/69)**: Shifting every placed destination VA by `+8` bytes fails against target `.text` bytes.
  - **1-bit corruption control (16/16)**: Flipping bit 0 of the first placed displacement fails `byte_progress.compare` (`relocation_qualified == False`).

## Results and limitations

| Metric | Value |
| --- | ---: |
| Eligible remaining masked `vaults` windows | 20 |
| Upgraded `vaults` windows | **16 / 20** (`6,092 B`) |
| Newly 100% raw-equal `vaults` windows | **4** (`920 B`, `w3-field-create-vault-action-json` ×2, `w3-field-subaccount-spot-transfer-json` ×2) |
| Proposed / Accepted / Rejected relocations | **69 / 69 / 0** |
| Raw-equal byte gain | **+253 B** |
| Staged `vaults` raw-equal totals | `113 / 129` windows (`27,316 / 27,806 B`) |

- **Gate request**: None (`identity` remains `false`; 16 windows in `vaults` still carry residual relocations).
