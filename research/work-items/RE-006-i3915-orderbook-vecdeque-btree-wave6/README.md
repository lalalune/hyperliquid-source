# RE-006-i3915-orderbook-vecdeque-btree-wave6

Clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 reconstruction of four complete first-party `orderbook` (Issue `#3915`) `.text` FDEs in Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

- `0x5b779f0..0x5b77c94` (`676 B`, **`11/11` = 100.00% raw-equal**): `<Vec<(u64, Val128)> as SpecFromIter<_, VecDeque::IntoIter>>::from_iter` CGU A.
- `0x5b79ef0..0x5b7a194` (`676 B`, **`11/11` = 100.00% raw-equal**): `<Vec<(u64, Val128)> as SpecFromIter<_, VecDeque::IntoIter>>::from_iter` CGU B.
- `0x5153d20..0x5153ed3` (`435 B`, `11/12` = 99.08% raw-equal): `<BTreeMap<u64, Val128> as FromIterator>::from_iter::<VecDeque>` CGU A.
- `0x515c470..0x515c623` (`435 B`, `11/12` = 99.08% raw-equal): `<BTreeMap<u64, Val128> as FromIterator>::from_iter::<VecDeque>` CGU B.

## Observations & Verification

- **Minimal locked workspace (`dep` + `app`, `tikv-jemallocator = "=0.6.0"`)**, `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `overflow-checks = false`, `#![forbid(unsafe_code)]`.
- Compiling `app`'s library target against upstream `dep` and linking via ThinLTO in `app`'s binary reproduces the exact `R_X86_64_GOTPCREL` call to `driftsort_main` in `BTreeMap::from_iter` while emitting `SpecFromIter` in the same post-ThinLTO object set.
- **Total**: `4` FDEs, `2,222 B`, `0` non-relocation byte differences, **`44 / 46` relocations placed from other parts of #115 (`2,214 / 2,222 B = 99.64%` raw-equal, `2 / 4` windows 100.00% raw-equal)**:
  - Pure-ELF GOT/PLT: `memcpy@got`, `_Unwind_Resume@plt`.
  - `.rela.dyn` `R_X86_64_RELATIVE` GOT slots to non-`orderbook` `foundation` windows: `_rjem_malloc`, `_rjem_sdallocx`, `handle_error`, `handle_alloc_error`, `panic_in_cleanup`, `driftsort_main` (`node115-coll-w12-4f3e4e0`, `node115-coll-w12-4f44440`).
  - Direct calls to non-`orderbook` `foundation` windows: `node115-rsc-5b142e0`, `node115-fde-twin-5b17440`, `node115-fde-twin-5b16a40`, `node115-i3929-sv-53e67a0`, `node115-rsc-51b8360`, `node115-rsc-51b9900`.
  - `VecDeque::drop` (`0x5859230`) read from the `+0x7` `E8` call inside held-out non-`orderbook` `foundation` window `node115-fde-twin-5b16a40`.
  - Intra-packet `SpecFromIter` calls (`0x5153d20 -> 0x5b79ef0`, `0x515c470 -> 0x5b779f0`).
  - Only the two unregistered `btree::append::bulk_push` calls (`0x4ccc300`, `0x4cf8060`) remain honestly masked.
- **Negative controls**: `+8 B` shift (`44/44` rejected), 1-bit unmasked flip (`4/4` rejected), `+1 B` VA shift (`4/4` rejected), and placement reversibility (`4/4` verified).
- **Determinism**: `--write --double-build` produces bit-identical `unlinked.bin`, `placed.bin`, and `comparison.json` across fresh temporary directories.

## Replay

```sh
cargo +1.95.0 test --manifest-path research/work-items/RE-006-i3915-orderbook-vecdeque-btree-wave6/Cargo.toml --offline --locked
python3 -B -O research/work-items/RE-006-i3915-orderbook-vecdeque-btree-wave6/verify.py --double-build
python3 -B -O -m unittest tests/test_orderbook_i3915_vecdeque_btree_wave6_115.py
```

**Where the operand values come from.** They are read out of #115 itself: its relocation and symbol tables, the addresses of matched `foundation` windows, and a call inside one of them.
The prediction is fixed before the window being checked is compared, but it is not independent of the target.
