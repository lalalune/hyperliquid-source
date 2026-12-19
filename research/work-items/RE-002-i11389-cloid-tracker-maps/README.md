# RE-002 (11389): client order id tracker remove and two indexmap instances

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF VAs.
Part of issue 11389 (vendored crates and serde). Status: partial; no gate changes.

## Result

Three complete #115 FDEs, 1,033 B (975 B raw-equal), are equal outside relocation fields to rustc 1.95.0 bodies built
with indexmap 2.7.1, hashbrown 0.15.2 and rustc-hash 2.1.0. Each relocation is resolved and checked (`census.json`).

| FDE | Bytes | Raw-equal | Function |
|---|---:|---:|---|
| 0x434dca0 | 295 | 273 | client order id tracker remove (component `orderbook`, first-party stand-in source) |
| 0x4716730 | 188 | 174 | `IndexMap::get`, 16-byte fixed-hash key, 8-byte value |
| 0x4715d00 | 550 | 528 | `IndexMap::swap_remove`, 20-byte fixed-hash key, 80-byte value |

Library callees that were compared agree. In 0x4716730 the call to 0x47175b0 is `IndexMap::hash` and the call to
0x3ee6620 is `hashbrown::raw::RawTable::find`. In 0x4715d00 the calls to 0x4717440 (`IndexMap::hash` for the
20-byte key) and 0x3ec5d20 (`erase_index`) agree. Our `IndexMapCore::swap_remove_full` has a different length from
0x3ed5de0 (1,289 B against 1,051 B) because ours inlines `RawTable::find` and #115 calls it. The drop of the value at
0x3ddd4f0 is a stand-in callee that is not compared. All five library callees of 0x434dca0 agree: 0x4717ae0 (`IndexMap::get_mut` for the user map), 0x3ec5d20,
0x3ed3cb0 (`swap_remove_full` of the Fx oid map), 0x47175b0 and 0x3ed5820 (`swap_remove_full` of the cloid map).
All of these callees were already registered by other packets. The two indexmap windows carry the dependency tag
`vendored-crates:indexmap` under component `foundation`. The tracker remove is first-party order-book code: component
`orderbook`, no dependency tag, as for the tracker writers in `RE-001-node115-cloid-tracker-writers`.

## Observations

- 0x4716730 tests a one-entry map by comparing 16 key bytes at bucket offset 0. Otherwise it hashes the key with
  the `RandomState` of the map (0x47175b0, which calls `DefaultHasher::write` once with length 16) and probes
  with 0x3ee6620. It returns the address of the value at bucket offset 0x18. The bucket stride is 0x20.
- The `Hash` of the key writes its 16 bytes with one `write` call and no length prefix. This is how the
  fixed-hash macro `construct_fixed_hash!` implements `Hash`. A `u128` key gives a different `IndexMap::hash`.
- Direct callers: 0x23e72e6, 0x23e79a6, 0x2c6afed, 0x2c6b0d9, 0x55f7a3d, 0x55f7b29, 0x55f87ad, 0x55f8899, 0x58f92d5
  and 0x58f9965. Six of them are inside the registered order-book `cancel_order` windows 0x2c6ad70, 0x55f77c0 and
  0x55f8530.
- 0x4715d00 has one direct caller, the spot user cleanup at 0x3bf66eb (window 0x3bf6520,
  `RE-007-risk-spot-prune`). Its buckets are 0x70 bytes: an 80-byte value at 0, the hash at 0x50 and a 20-byte key
  at 0x58. `None` is 0x8000000000000001 in the first value word, so the first field of the value is an enum that
  already uses the capacity niche 0x8000000000000000. The spot prune packet describes this as a deque-or-tree store.
- Two FDEs that had no window use the same maps. Each is reached through a GOT slot (0x64e5a40 and 0x64e5a88), and 27
  `call [rip+...]` sites go through those slots. 0x434dca0 (295 B) looks up a user (0x4717ae0), removes an oid
  from an Fx-hashed oid-to-cloid map and then removes that cloid from the cloid-to-oid map. 0x434ddd0 (537 B) does
  `entry(user).or_default()`, then inserts in both maps and removes the stale opposite entries. It returns early
  when the replaced cloid equals the new one.

## Not matched (not registered)

- Tracker insert, 0x434ddd0 (537 B). In the first version of this harness (commit 949f4a8e78 on main, which has no spot user
  map) our `CloidTracker::insert` had the same length, and 139 of 141 instructions were equal in place. Only the
  test of the optional oid returned by the second `insert` differed: #115 uses `cmp dword [rsp+0x40], 1; jne`,
  ours used `cmp byte [rsp+0x40], 0; je`. In the current harness insert inlines more and is 940 B (`offline.log`).
  The extra spot user map changes how the units are split. It is what puts the user `get_mut` out of line, which
  the remove at 0x434dca0 needs.

## Method

`harness/` is a single binary crate with these types: a cloid wrapping H128, `User` = H160 (both fixed-hash
0.8.0), an oid wrapping u64 and `SeqMap`, a newtype over `IndexMap` with a hasher parameter. The field layout
follows the state readers in this repo (`RE-001-node115-state-json-readers`, `UserCloidTracker` and
`CloidTracker`). Two lookups sit behind `std::hint::cold_path`, so `get` stays out of line as it does in #115.
The spot user value is modelled as two stores (each a `VecDeque` or a `BTreeMap`, with deque rows of 32 and
24 bytes) and two `u64` words, 80 bytes in all. This is a layout stand-in. Extra index maps keyed by H256, String and byte vectors keep `DefaultHasher::write` out of line. `census.py`
reuses the pair-store census (`RE-002-i3929-pair-store-json-seq`): every indexmap or hashbrown function in the
build that is at least 32 B long is compared with every uncompared #115 FDE of the same length. Shorter bodies are
skipped, because a 1-byte `ret` matches unrelated empty functions. Each relocation is then resolved and checked.
`insn_diff.py` prints the instruction-level comparisons in `offline.log`.

## Not established

- The Rust names of the keys, the values and the tracker and spot user types. `Cloid`, `User`, `Oid` and `CloidTracker` are
  stand-ins taken from the state-reader model.
- The node source for 0x434ddd0, and the Rust names for 0x434dca0. The remove window shows that our source has the
  same compiled form, not that it is the same text.

## Reproduce

    python3 research/work-items/RE-002-i11389-cloid-tracker-maps/census.py --verify
    CARGO_TARGET_DIR=$TMPDIR/ct python3 research/work-items/RE-002-i11389-cloid-tracker-maps/census.py --verify --rebuild
    python3 research/work-items/RE-002-i11389-cloid-tracker-maps/insn_diff.py 0x434ddd0 0x434dfe9 \
      $TMPDIR/ct/x86_64-unknown-linux-gnu/release/hl_i11389_cloid_tracker CloidTracker6insert
    python3 tools/run_tests.py --only test_i11389_cloid_tracker_maps_115.py
