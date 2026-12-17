# RE-011-i3921-info-api-relocations-wave2-115

Zero-peeking relocation placement wave (Wave 2) for **98** registered first-party `info-api` (`#3921`) windows strictly disjoint from Wave 1 (`RE-011-i3921-info-api-relocations-wave1-115`) in Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Zero-Peeking Provenance

- Covers **98** remaining first-party `info-api` windows across reference placements, identity batches, and L4 wrapper/ctor windows.
- Places **404** relocations strictly zero-peeking from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE` slots targeting disjoint `foundation` windows, and disjoint `foundation` direct callees (`component == "foundation"`).
- Upgrades **67** first-party `info-api` windows to `0` remaining relocations (**12** newly `100.00%` raw-equal windows; `+1,496 B` net raw-equal gain).

## Verification

- `python3 -B -O research/work-items/RE-011-i3921-info-api-relocations-wave2-115/rebuild.py --check`
- `python3 -B -O -m unittest tests/test_info_api_i3921_relocations_wave2_115.py`
