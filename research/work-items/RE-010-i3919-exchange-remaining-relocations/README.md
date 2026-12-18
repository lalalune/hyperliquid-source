# RE-010-i3919-exchange-remaining-relocations

## Scope and Target

- **GitHub Issue**: #3919 (`Node #115 acceptance: Exchange orchestration (exchange)`)
- **Batch**: Batch 2 (strictly disjoint from Batch 1 `RE-010-i3919-exchange-rodata-got-placements`, commit `0972a7f01`)
- **Target ELF**: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component**: `exchange` (first-party windows only; 0 new coverage extent, 0 dependency drift, `identity` gate remains `false`)

## Method (Zero-Peeking Independent Relocation Placement)

`rebuild.py` resolves `R_X86_64_PC32`, `R_X86_64_PLT32`, and `R_X86_64_GOTPCREL` displacements across remaining untouched `exchange` windows from 15 pinned historical census/consolidation packets without reading any `exchange` target `.text` bytes during prediction:

1. **Whole-description `.rodata` literal matching (`rodata_expecting`)**: Unique `.rodata` literal lookup for remaining `Visitor::expecting` FDEs (`first-party-byte-census` and `serde-*`). Multi-hit `debug-wave1` literals remain skipped.
2. **16-byte-aligned `.rodata.cst16` SIMD chunk matching (`rodata_simd16`)**: Unlinked `movdqu [rsi+off]` + `pcmpeqb` + branch variant index (`AbstractionKind` RMP/JSON, `ConvertToMultiSigUserAction` RMP/JSON) matched against globally unique 16-byte-aligned `.rodata` chunks outside verbatim full-string literals.
3. **Blind `.rodata` PIC jump-table scanning (`rodata_jtable`)**: Scans 4-byte-aligned relative jump tables in `.rodata` using only unlinked instruction boundaries and switch-bound immediates.
4. **`.data.rel.ro` `&[&str]` slice tables (`dr_slice_table_reg3`)**: Matches `.rela.dyn` `R_X86_64_RELATIVE` slice tables against visitor field/variant schemas from the pinned census JSON and `src/node115-first-party-byte-census`.
5. **Unique `.rodata` `Serialize` literals (`rodata_serialize_literal`)**: Pairs unlinked `lea` + length immediates with unique `.rodata` hits from `authenticated_strings`.
6. **Strictly held-out non-`exchange` witnesses (`component != "exchange"`)**: Extracts shared runtime/serde/unwind/serialize helpers (`nv_got_sdallocx`, `nv_from_utf8_lossy`, `nv_plt_unwind_resume`, `nv_serde_err`, `nv_serialize_got`, `nv_ws_got`) strictly from non-`exchange` windows in the same pinned packets.

Every predicted destination vector is frozen before inspecting `exchange` target `.text` bytes. Every placed slot is checked against a `+8`-byte destination shift negative control, every upgraded window is checked against a 1-bit corruption control, and zeroing placed slots recovers the archived unlinked compiler bytes identically.

## Results

- **Scanned eligible untouched `exchange` windows**: `139`
- **Upgraded `exchange` windows**: `103` (`36,770` B)
- **Newly 100% raw-equal `exchange` FDEs (`relocations: null`)**: `57` (`10,176` B; raises `exchange` `raw_equal_windows` from `127` to `184 / 283`)
- **Proposed / accepted / rejected relocations**: `278 / 278` placed (`0` rejected, `100.00%` precision)
  - `nv_serde_err`: `41`
  - `nv_serialize_got`: `40`
  - `nv_got_sdallocx`: `36`
  - `rodata_expecting`: `33`
  - `rodata_simd16`: `30`
  - `dr_slice_table_reg3`: `24`
  - `nv_plt_unwind_resume`: `22`
  - `nv_from_utf8_lossy`: `19`
  - `rodata_jtable`: `14`
  - `nv_ws_got`: `12`
  - `rodata_serialize_literal`: `7`
- **Raw-equal byte gain**: `+1,081` B
- **Negative controls**: `278 / 278` `+8`-byte shifts rejected; `103 / 103` 1-bit flips rejected; `103 / 103` reversals verified.
- **Remaining gaps**: Unplaced multi-CGU / type-specific call and data relocations in the `46` partially placed windows (and the `36` unplaced windows, including `27` multi-occurrence `debug-wave1` literals) remain honestly masked.

## Historical scan and current owner

Batch 2 scanned the 139 eligible inputs at
`0972a7f014c89e1e902372030d7fdb37da72a1e6`. At
`42f46792e2d49e2dabc01c1bbab27d7f56f91bf9`, 138 of those inputs belong to
Exchange. Only the component and label of `node115-fp-w5-exchange-1696db0`
changed. The historical replay pins the 139 IDs and each original interval,
target digest, source descriptor, evidence path and relocation pointer. It
scans the formatter but excludes it from witnesses and rejects any proposed
placement there. The 103 upgrades, three comparison files and current
Storage owner remain unchanged.

FDE `0xcc4dd4` covers `[0x1696db0,0x1696dfe)`. Wave 5 consolidation
record 5 uses 78 bytes at source offset 898. All 54 bytes outside its six
four-byte fields agree. Tags 0 and 1 select `Exchange` and `Rpc`. The other
branch selects `EvmState`. All three branches tail-jump through slot
`0x64df720`. The directory builder loads the formatter via `0x64e2078`
at `0x5b80245` and calls the directory constructor through `0x64e20c0`
at `0x5b80269`. This supports the Storage attribution and the inferred
[RocksDbShard name](../RE-009-i3910-b-hub-owners/README.md).
The original ExchangeKind label remains in the historical census.

## Reproduction and Verification

```bash
(cd research/work-items/RE-010-i3919-exchange-remaining-relocations && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-i3919-exchange-remaining-relocations/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_exchange_i3919_remaining_relocations_115.py
```
