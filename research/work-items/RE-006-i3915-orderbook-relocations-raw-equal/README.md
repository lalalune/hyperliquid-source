# RE-006-i3915-orderbook-relocations-raw-equal

Relocation operands predicted from other parts of Linux x86-64 **Hyperliquid `hl-node` #115**
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) first-party `orderbook`
windows (Issue `#3915`).

## Method

`rebuild.py` resolves `R_X86_64_PC32`, `R_X86_64_PLT32`, and `R_X86_64_GOTPCREL` displacements
for eligible `orderbook` windows in `research/byte-windows.json` from the evidence below,
freezing every predicted destination vector before comparing any `orderbook` body:

1. Whole-description `.rodata` literal lookup for `Visitor::expecting` FDEs (`rodata_expecting`).
2. 4-byte-aligned `.rodata` relative jump-table scanning using only unlinked instruction boundaries
   and switch-bound immediates (`rodata_jtable`).
3. 8-byte-aligned `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn` `R_X86_64_RELATIVE`
   entries using each visitor's recorded field/variant string list (`dr_slice_table_reg3`).
4. 16-byte-aligned `.rodata.cst16` SIMD constant lookup for `pcmpeqb` visitor comparisons
   (`rodata_simd16`).
5. Strictly held-out non-`orderbook` (`component != "orderbook"`) witness windows from the same
   pinned historical censuses for shared runtime/serde/alloc/unwind/serialize/debug helpers
   (`nv_got_sdallocx`, `nv_from_utf8_lossy`, `nv_plt_unwind_resume`, `nv_serde_err`,
   `nv_serialize_got`, `nv_debug_got`).

Any predicted relocation that does not match target `.text` is reverted to its four unlinked
compiler zero bytes, left in the surviving relocation mask, and recorded honestly in
`comparison.json` / `rejected.bin`.

## Verified Results (#115)

- Eligible `orderbook` windows scanned: **416**
- Upgraded `orderbook` windows: **263**
- Newly 100% raw-equal `orderbook` windows (0 surviving relocations): **138** (**20,255 B**)
- Relocations placed: **831 / 833** (`99.76%` precision; **2** honest rejections on 25-byte
  `expecting` length-18 template collisions `0x26a1820` & `0x3f14690`, preserved in `rejected.bin`)
- Net raw-equal byte gain: **+3,247 B**
- Negative controls (all verified on every run):
  - `+8`-byte displacement shift on all **831 / 831** accepted relocations -> **831 / 831 rejected**
  - `1`-bit flip on first non-relocation byte of all **263 / 263** upgraded windows -> **263 / 263 rejected**
  - Reversibility (zeroing placed slots recovers exact `prior_candidate.source.body_sha256`): **263 / 263 verified**
- Cross-host determinism: `comparison.json` contains no host Python/OS/library runtime version
  metadata, so `rebuild.py --check` matches byte-for-byte across Ubuntu 24.04 (Python 3.12) and
  host Linux (Python 3.14).

## Reproduction

```bash
python3 research/work-items/RE-006-i3915-orderbook-relocations-raw-equal/rebuild.py --check
python3 -O -B -m unittest -v tests/test_orderbook_i3915_relocations_raw_equal_115.py
```

**Where the operand values come from.** They are read out of #115 itself: its `.rodata`, `.data.rel.ro` and relocation tables, and the code of matched windows of other components.
Rule 1 looks up recorded names. The [description witness packet](../RE-007-alt-visitor-description-witness/README.md)
later found that those names had first been read through the same operand, so for `expecting` bodies rule 1 checks
nothing new.
The prediction is fixed before the window being checked is compared, but it is not independent of the target.
