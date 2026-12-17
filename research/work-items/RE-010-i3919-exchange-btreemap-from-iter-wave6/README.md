# RE-010-i3919-exchange-btreemap-from-iter-wave6

Clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 reconstruction of two complete first-party `exchange` (Issue `#3919`) `.text` FDEs in Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

- `0x23a69c0..0x23a6b38` (`376 B`, **`9/9` = 100.00% raw-equal**): `<BTreeMap<u64, Val32> as FromIterator>::from_iter` CGU A.
- `0x5153700..0x5153878` (`376 B`, **`9/9` = 100.00% raw-equal**): `<BTreeMap<u64, Val32> as FromIterator>::from_iter` CGU B.

## Observations & Verification

- **Minimal locked workspace (`dep` + `app`, `tikv-jemallocator = "=0.6.0"`)**, `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `overflow-checks = false`, `#![forbid(unsafe_code)]`.
- Compiling `app`'s library target against upstream `dep` and linking via ThinLTO in `app`'s binary reproduces the exact `R_X86_64_GOTPCREL` call to `driftsort_main` in `BTreeMap::from_iter`.
- **Total**: `2` FDEs, `752 B`, `0` non-relocation byte differences, **`18 / 18` zero-peeking relocations placed (`752 / 752 B = 100.00%` raw-equal, `2 / 2` windows 100.00% raw-equal, `0` remaining)**:
  - Pure-ELF PLT: `_Unwind_Resume@plt`.
  - `.rela.dyn` `R_X86_64_RELATIVE` GOT slots to non-`exchange` `foundation` windows: `_rjem_malloc`, `_rjem_sdallocx`, `handle_alloc_error`, `driftsort_main` (`node115-coll-w12-4f39680`).
  - Direct calls to non-`exchange` `foundation` windows: `node115-coll-w12-22ca470` / `node115-coll-w12-5ad3bd0`, `node115-rsc-1d36230` / `node115-rsc-4cdd8b0`, `node115-coll-w12-26cdd20` / `node115-coll-w12-53e5c30`, `node115-w20-unattributed-a-242d250` / `node115-w20-unattributed-b-51b62e0`.
- **Negative controls**: `+8 B` shift (`18/18` rejected), 1-bit unmasked flip (`2/2` rejected), `+1 B` VA shift (`2/2` rejected), and placement reversibility (`2/2` verified).
- **Determinism**: `--write --double-build` produces bit-identical `unlinked.bin`, `placed.bin`, and `comparison.json` across fresh temporary directories.

## Replay

```sh
cargo +1.95.0 test --manifest-path research/work-items/RE-010-i3919-exchange-btreemap-from-iter-wave6/Cargo.toml --offline --locked
python3 -B -O research/work-items/RE-010-i3919-exchange-btreemap-from-iter-wave6/verify.py --double-build
python3 -B -O -m unittest tests/test_exchange_i3919_btreemap_from_iter_wave6_115.py
```
