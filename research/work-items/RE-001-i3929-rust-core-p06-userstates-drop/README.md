RE-001 (rust-core-p06, #3929): drop glue of the clearinghouse UserStates and Oracle records on node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Every number below is in [offline.log](offline.log) or in [census.json](census.json).

## Result

Eight complete #115 FDEs equal a rustc 1.95.0 ThinLTO body in every byte outside the relocation fields:

| Type | Shape | Copies | Bytes | Raw-equal |
| --- | --- | --- | ---: | ---: |
| `drop_in_place::<UserStates>` | `13c58b612c` | `0x302cd20` `0x38fac80` `0x3d92660` `0x3f3f930` `0x44e28e0` | 5,025 | 4,456 |
| `drop_in_place::<Oracle>` | `24a849bc8e` | `0x302c6a0` `0x38fa700` `0x3f3f360` | 3,516 | 3,282 |
| **Total** | | 8 | **8,541** | **7,738** |

One compiled body per type serves all its copies. The operand check of RE-008 (imports, allocator, GOT calls, callee
families) accepts all 8. The copies differ only in cleanup-path callees (local copies of the map and Vec drops).

## Observations

- `0x3006550` tail-jumps to `0x302cd20` when word 0 is not the `Result` niche. Its callers decode the record whose
  visitor refers to the string run at `0x7951bb`: `user_to_state`, `users_with_positions`,
  `check_all_users_for_liquidatables`, `asset_to_oi_szi`, `open_order_tracker`, `ar`, `struct UserStates with 6 elements`.
- `0x3005ff0` does the same for `0x302c6a0`; its callers (`0x31d2240`) refer to `struct Oracle with 9 elements`.
  The field-name matcher at `0x2d132e2` gives the declaration order pxs2, err_dur_guard, ror, msoe, lmpe, psro, pmpo, pmep, mpcg.
- The UserStates drop order in #115 is: IndexMap at 0x00 (rows of 0x98 bytes, row drop out of line), BTreeSet at 0xb0, L1Map at 0x90
  (16-byte rows), IndexMap at 0x48 (rows of 0x70 bytes, `Vec::drop` out of line), BTreeSet at 0xc8. That is the wire order above.

## Method

[build.py](build.py) copies the state harness of `RE-008-alt-state-type-decoders` (type definitions written there,
not here) and makes two edits:

1. Fields in #115 order. UserStates: RE-008 declared `open_order_tracker` before `asset_to_oi_szi`, which reverses two
   drops. Oracle: RE-008 declared `lmpe` before `msoe` and `psro` last; with that order `MidToSpotOracleEmaTracker`
   lands at 0xd0, not 0xb0 (seen in a scratch build that is not part of the logged evidence).
2. The address of `<btree_map::IntoIter<K, V> as Iterator>::next` is taken for the maps of both records (the list is
   `PINS` in build.py). Then `dying_next` stays a shared out-of-line function and `BTreeMap::drop` is inlined into the
   record drop, as #115 does (for example it calls `dying_next` at `0x3908620` directly).

[census.py](census.py) searches every post-ThinLTO function of equal length (RE-008's search and operand check) and keeps
only `drop_in_place::<UserStates>` or `drop_in_place::<Oracle>` of `alt_state_decode`, by address.

Negative control, in offline.log: without edit 2 the same build gives shorter bodies that call `BTreeMap::drop` out of
line and match none of the eight.

## Inference and limits

- The field types are RE-008's reconstructions; only their drop-relevant layout is tested here (row sizes, map kinds,
  field order). Names come from the #115 strings.
- Relocation fields are masked. No linked image is claimed.
- Compiler-generated drop glue of a project type: registered as `foundation` with dependency `rust-core`, like the
  `PerpUserState` drops of RE-008-alt-exchange-book-records. No gate changes.
- Not covered: the `Result<UserStates, rmp_serde::decode::Error>` drops (`0x3006550`, `0x3f20d50`) and the matching
  `Result<Oracle, _>` drop (`0x3005ff0`); their error-variant jump table differs from this build.
- RE-008's own Oracle and UserStates field orders are left unchanged; this packet only edits its copy.

## Reproduce

```sh
python3 build.py "$WORK"
python3 census.py --verify "$WORK/target/x86_64-unknown-linux-gnu/release/deps"
python3 build.py "$WORK-neg" --without-pin
python3 census.py --probe "$WORK-neg/target/x86_64-unknown-linux-gnu/release/deps"
python3 tools/run_tests.py --only test_rust_core_p06_userstates_drop_115.py
```
