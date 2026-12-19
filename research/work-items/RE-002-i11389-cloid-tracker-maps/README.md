# RE-002 (11389): indexmap lookup behind the client order id tracker

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF VAs.
Part of issue 11389 (vendored crates and serde). Status: partial; no gate changes.

## Result

One complete #115 FDE, 0x4716730 (188 B, 174 B raw-equal), is equal outside relocation fields to the rustc 1.95.0
body of `indexmap::IndexMap::<K, V, RandomState>::get` (indexmap 2.7.1, hashbrown 0.15.2) with a 16-byte fixed-hash
key and an 8-byte value. Both callees agree: the call to 0x47175b0 is `IndexMap::hash` and the call to 0x3ee6620 is
`hashbrown::raw::RawTable::find`. Each is equal to our body outside relocations (`census.json`, `calls`). Both were
already registered by other packets. Dependency tag `vendored-crates:indexmap`, component `foundation`.

## Observations

- 0x4716730 tests a one-entry map by comparing 16 key bytes at bucket offset 0. Otherwise it hashes the key with
  the `RandomState` of the map (0x47175b0, which calls `DefaultHasher::write` once with length 16) and probes
  with 0x3ee6620. It returns the address of the value at bucket offset 0x18. The bucket stride is 0x20.
- The `Hash` of the key writes its 16 bytes with one `write` call and no length prefix. This is how the
  fixed-hash macro `construct_fixed_hash!` implements `Hash`. A `u128` key gives a different `IndexMap::hash`.
- Direct callers: 0x23e72e6, 0x23e79a6, 0x2c6afed, 0x2c6b0d9, 0x55f7a3d, 0x55f7b29, 0x55f87ad, 0x55f8899, 0x58f92d5
  and 0x58f9965. Six of them are inside the registered order-book `cancel_order` windows 0x2c6ad70, 0x55f77c0 and
  0x55f8530.
- Two unregistered FDEs use the same maps. Each is reached through a GOT slot (0x64e5a40 and 0x64e5a88), and 27
  `call [rip+...]` sites go through those slots. 0x434dca0 (295 B) looks up a user (0x4717ae0), removes an oid
  from an Fx-hashed oid-to-cloid map and then removes that cloid from the cloid-to-oid map. 0x434ddd0 (537 B) does
  `entry(user).or_default()`, then inserts in both maps and removes the stale opposite entries. It returns early
  when the replaced cloid equals the new one.

## Not matched (not registered)

- Our `CloidTracker::insert` model of 0x434ddd0 has the same length (537 B), and 139 of 141 instructions are equal
  in place. Only the test of the optional oid returned by the second `insert` differs: #115 uses
  `cmp dword [rsp+0x40], 1; jne`, ours uses `cmp byte [rsp+0x40], 0; je` (`offline.log`). Other source forms of that test were
  tried in scratch builds only; they are not part of the evidence here.
- Our model of 0x434dca0 inlines the user lookup. #115 calls 0x4717ae0 out of line, and that is its only direct
  caller. 462 B against 295 B.

## Method

`harness/` is a single binary crate with these types: a cloid wrapping H128, `User` = H160 (both fixed-hash
0.8.0), an oid wrapping u64 and `SeqMap`, a newtype over `IndexMap` with a hasher parameter. The field layout
follows the state readers in this repo (`RE-001-node115-state-json-readers`, `UserCloidTracker` and
`CloidTracker`). Two lookups sit behind `std::hint::cold_path`, so `get` stays out of line as it does in #115.
Extra index maps keyed by H256, String and byte vectors keep `DefaultHasher::write` out of line. `census.py`
reuses the pair-store census (`RE-002-i3929-pair-store-json-seq`): every indexmap or hashbrown function in the
build that is at least 32 B long is compared with every uncompared #115 FDE of the same length. Shorter bodies are
skipped, because a 1-byte `ret` matches unrelated empty functions. Each relocation is then resolved and checked.
`insn_diff.py` prints the instruction-level comparisons in `offline.log`.

## Not established

- The Rust names of the key, the value and the tracker types. `Cloid`, `User`, `Oid` and `CloidTracker` are
  stand-ins taken from the state-reader model.
- The node source for 0x434dca0 and 0x434ddd0.

## Reproduce

    python3 research/work-items/RE-002-i11389-cloid-tracker-maps/census.py --verify
    CARGO_TARGET_DIR=$TMPDIR/ct python3 research/work-items/RE-002-i11389-cloid-tracker-maps/census.py --verify --rebuild
    python3 research/work-items/RE-002-i11389-cloid-tracker-maps/insn_diff.py 0x434ddd0 0x434dfe9 \
      $TMPDIR/ct/x86_64-unknown-linux-gnu/release/hl_i11389_cloid_tracker CloidTracker6insert
    python3 tools/run_tests.py --only test_i11389_cloid_tracker_maps_115.py
