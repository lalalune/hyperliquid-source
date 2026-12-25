# RE-001-i3906-foundation-l1map-filter-collect-pair

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `foundation` (`#3906`)
- **Scope:** Two previously uncovered complete `.eh_frame` FDEs (`+1,126 B` net-new `.text`, `0` non-relocation byte differences):
  1. `0x5a329e0..0x5a32bd9` (`505 B`, `498/505 B` raw-equal, `2` ELF relocations, `0` non-reloc diffs): `<&mut F as FnMut<(&User,)>>::call_mut` closure performing `L1Map<User, Val24>::get(&key).filter(|v| v.a <= 100).map(|v| (*user, *v))` at offset `+0x128` of the enclosing state struct (`Small` `VecDeque::binary_search_by` via `0x57f6cd0`, `Large` inline `BTreeMap` search via `memcmp(..., 0x14)`).
  2. `0x5b7ca10..0x5b7cc7d` (`621 B`, `585/621 B` raw-equal, `10` ELF relocations, `0` non-reloc diffs): `<Vec<(User, Val24)> as SpecFromIterNested>::from_iter` collecting `BTreeSet<User>::iter().filter_map(closure)` with non-inlined calls to `btree::map::Iter::next` (`0x5138730`), `<&mut F as FnMut>::call_mut` (`0x5a329e0`), and `RawVecInner::do_reserve_and_handle` (`0x5963a10`).

## Verification & Controls

The `probe/` workspace uses `#![forbid(unsafe_code)]`, `rustc +1.95.0 --offline --locked`, zero `-Z` flags, empty `CARGO_HOME`, and only 6 repo-vendored packages (`tikv-jemallocator =0.6.0` and its transitive C/libc build dependencies via relative `[patch.crates-io]` paths).

- `verify.py --rebuild --double-build` runs strictly read-only (disk writes gated behind `--write`), verifies two independent clean-target-dir builds produce bit-identical `bodies.bin`, runs `cargo +1.95.0 test --lib --offline --locked -p base -p node` under `-D warnings`, and verifies:
  - 2 compiled source negative controls (`control_threshold_99` changing `<= 100` to `<= 99` rejected on `0x5a329e0`; `control_skip_one` adding `.skip(1)` rejected on `0x5b7ca10`),
  - 6 non-relocation byte-flip mutations (first/middle/last on each window) rejected,
  - 12/12 single-relocation omissions rejected.
