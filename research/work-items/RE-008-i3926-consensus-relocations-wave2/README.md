# RE-008 (#3926): Node #115 `consensus` Zero-Peeking Relocation Placements (Wave 2)

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `consensus` (`node/consensus/*`, issue `#3926`)
- Gates: `identity=false` (unchanged; this packet resolves relocations on existing matched windows and does not flip any acceptance gate)

## Scope

Strictly disjoint from `RE-008-i3926-consensus-peer-relocations` (excludes all `116` peer-relocated window IDs). Evaluates `66` eligible untouched first-party `consensus` byte-windows across `RE-001-node115-first-party-{wave4-consolidation,debug-wave1-census,byte-census,serde-wave2-census,serde-wave3-census,wave6-consolidation,ws-thinlto-wave1-census}`. No captured code execution, private keys, or live networking.

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 2 before reading any target `consensus` `.text` displacement bytes:

1. **Whole-description `.rodata` literal matching (`rodata_expecting`, `18` slots):** Unique singleton `.rodata` matches for `Visitor::expecting` diagnostic strings gated by unlinked `mov edx, <len>` across `wave4-consolidation` (`15`) and `debug-wave1-census` (`3`); multi-copy strings (`ValidatorHardPolicy`, `Validator`, `RawSignatureTracker`, `SignatureTracker`) are honestly skipped.
2. **`.data.rel.ro` `&[&str]` slice-table lookup (`dr_slice_table_reg3`, `12` slots):** Resolves variant/field `&[&str]` tables for `VoteChoice`, `ProposalCategory`, `[height, l1Hash, signature]`, and `[slotId, ip, maxGas]` via `.rela.dyn` `R_X86_64_RELATIVE` entries.
3. **Strictly held-out non-`consensus` witnesses (`nv_serde_err`: `12`, `nv_got_sdallocx`: `8`, `nv_from_utf8_lossy`: `4`, `nv_plt_unwind_resume`: `4`):** Collects runtime helper witnesses solely from `component != "consensus"` windows.

## Measured Results

- **Eligible / Upgraded / Skipped windows:** `66` eligible, **`30` upgraded (`3,089 B`)**, `36` honestly skipped (`Debug::fmt`, multi-copy expecting strings, `RetiredSigner::visit_seq`)
- **Newly 100% raw-equal `consensus` windows:** **`30 / 30` (`3,089 / 3,089 B`, `0` surviving open relocations)** — covers all `8/8` `l1/governance` `VoteChoice`/`ProposalCategory` RMP/JSON visitors, `4/4` untouched `serde-wave2/3` `visit_bytes` visitors, and `18` singleton `Visitor::expecting` stubs
- **Placed relocations:** **`58 / 58`** proposed (**`0` mismatches**), **`+228` raw-equal bytes** (`2,861 -> 3,089 / 3,089 B`, `100.00%` raw-equal across upgraded windows)

## Negative Controls & Verification

- **+8-byte shift controls:** `58 / 58` rejected
- **1-bit non-relocation flip controls:** `30 / 30` rejected (captured in `rejected.bin`)
- **Zeroing reversibility:** `30 / 30` placed windows revert byte-for-byte to exact `prior_candidate.source.body_sha256`
- **Deterministic reproduction (works under `-O`):**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-008-i3926-consensus-relocations-wave2/rebuild.py --check
  PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_consensus_i3926_relocations_wave2_115.py
  (cd research/work-items/RE-008-i3926-consensus-relocations-wave2 && sha256sum -c MANIFEST.sha256)
  ```

## Pinned eligible set (2026-12-17)

`eligible-ids.json` lists the 66 windows this packet was built on. `rebuild.py` reads
eligibility and the held-out witness exclusion from that list instead of the live
`component == "consensus"` field. Reason: `node115-fp-w4-2c7d470` (ValidatorL1StatusAction
expecting) and `node115-fp-dbg-w1-consensus-29b06b0` (SignValidatorSetUpdateAction expecting)
were later re-owned to `action-wire`, which dropped them from the eligible set and shifted
every later offset in `placed.bin`. With the pinned list the rebuild reproduces the committed
`placed.bin`, `rejected.bin` and `comparison.json` byte for byte (66 eligible, 30 upgraded,
0 prediction mismatches). Generated registry entries now keep each window's live owner.
