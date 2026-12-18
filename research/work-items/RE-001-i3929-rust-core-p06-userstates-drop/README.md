RE-001 (rust-core-p06, #3929): drop glue of the clearinghouse UserStates record on node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Every number below is in [offline.log](offline.log) or in [census.json](census.json).

## Result

Five complete #115 FDEs of 1,005 bytes each (shape `13c58b612c` of the part list) equal the rustc 1.95.0 ThinLTO body of
`core::ptr::drop_in_place::<UserStates>` in every byte outside the relocation fields:
`0x302cd20`, `0x38fac80`, `0x3d92660`, `0x3f3f930`, `0x44e28e0`. 5,025 bytes, 4,456 of them raw-equal, one compiled body.
The operand check of RE-008 (imports, allocator, GOT calls, callee families) accepts all 5. The copies differ only in
cleanup-path callees (local copies of the IndexMap, L1Map and Vec drops), so one body serves all five.

## Observations

- `0x3006550` tail-jumps to `0x302cd20` when word 0 is not the `Result` niche. Its callers decode the record whose
  visitor refers to the string run at `0x7951bb`: `user_to_state`, `users_with_positions`,
  `check_all_users_for_liquidatables`, `asset_to_oi_szi`, `open_order_tracker`, `ar`, `struct UserStates with 6 elements`.
- The drop order in #115 is: IndexMap at 0x00 (rows of 0x98 bytes, row drop out of line), BTreeSet at 0xb0, L1Map at 0x90
  (16-byte rows), IndexMap at 0x48 (rows of 0x70 bytes, `Vec::drop` out of line), BTreeSet at 0xc8. That is the wire order above.

## Method

[build.py](build.py) copies the `UserStates` harness of `RE-008-alt-state-type-decoders` (type definitions written there,
not here) and makes two edits:

1. Fields in the #115 wire order: RE-008 declared `open_order_tracker` before `asset_to_oi_szi`, which reverses two drops.
2. The address of `<btree_map::IntoIter<Perp, Szi> as Iterator>::next` is taken. Then `dying_next` stays one shared
   out-of-line function and `BTreeMap<Perp, Szi>::drop` is inlined into the record drop, as #115 does (it calls
   `dying_next` at `0x3908620` directly).

[census.py](census.py) searches every post-ThinLTO function of equal length (RE-008's search and operand check) and keeps
only `drop_in_place::<alt_state_decode::trackers::UserStates>`.

Negative control, in offline.log: without edit 2 the same build gives a shorter body that calls `BTreeMap::drop` out of
line and matches none of the five.

## Inference and limits

- The field types are RE-008's reconstructions; only their drop-relevant layout is tested here (row sizes, map kinds,
  field order). Names come from the #115 strings.
- Relocation fields are masked. No linked image is claimed.
- Compiler-generated drop glue of a project type: registered as `foundation` with dependency `rust-core`, like the
  `PerpUserState` drops of RE-008-alt-exchange-book-records. No gate changes.
- Not covered: the `Result<UserStates, rmp_serde::decode::Error>` drops (`0x3006550`, `0x3f20d50`); their error-variant
  jump table differs from this build.

## Reproduce

```sh
python3 build.py "$WORK"
python3 census.py --verify "$WORK/target/x86_64-unknown-linux-gnu/release/deps"
python3 build.py "$WORK-neg" --without-pin
python3 census.py --probe "$WORK-neg/target/x86_64-unknown-linux-gnu/release/deps"
python3 tools/run_tests.py --only test_rust_core_p06_userstates_drop_115.py
```
