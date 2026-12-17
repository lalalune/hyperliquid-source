# RE-011-i3918-evm-relocations-wave1-115

Zero-peeking relocation placement wave (Wave 1) for **45** registered first-party `evm` (`#3918`) windows backed by `RE-011-alt-evm-decoders`, `RE-008-alt-epoch-records`, and `RE-008-alt-serializer-abi` in Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Zero-Peeking Provenance

- Places **2,032** template-invariant relocations across **45** registered `evm` windows strictly zero-peeking from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got` `R_X86_64_RELATIVE` slots targeting disjoint `foundation` windows, and disjoint `foundation` direct callees (`component == "foundation"`).
- `place_window_zero_peeking` never reads target `.text` bytes; target `.text` is consulted only after placement for `byte_progress.compare` verification and negative controls.

## Verification

- `python3 -B -O research/work-items/RE-011-i3918-evm-relocations-wave1-115/rebuild.py --check`
- `python3 -B -O -m unittest tests/test_evm_i3918_relocations_wave1_115.py`
