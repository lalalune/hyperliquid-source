# RE-012 · Consensus Recent<K, V>::insert over L1Map (0x2cacdb0, 0x2cad590)

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `consensus`. This packet registers two new windows, 1,257 bytes in all. It changes no gate.

## Observations (committed output: offline.log, hashes/records.json, small/records.json)

- `0x2cacdb0` (630 B) and `0x2cad590` (627 B) are one generic method in two instances. Callers pass a
  `core::panic::Location` in `rcx` and the callee never reads it, so the method is `#[track_caller]`:
  `0x2e20035` passes `node/src/consensus/mempool.rs:826:44` to `0x2cacdb0`, `0x2e1023a` passes
  `node/src/consensus/state.rs:682:39` to `0x2cad590`.
- Layout of `self`: `VecDeque<K>` at +0, the node `L1Map<K, V>` at +0x20, the limit at +0x40. The body calls
  `L1Map::entry`, then either overwrites an occupied value through one shared bounds check (`Out of bounds access`,
  Location `base/src/l1_map/entry.rs:64:17` at `0x642faf0`) or inserts (btree `VacantEntry::insert_entry` out of
  line, the sorted-deque insert inlined) and pushes the key. Then it pops keys and calls `L1Map::remove` while
  `keys.len() > limit`. The trim loop appears twice, once after each arm.
- `src/` built with `build.sh` (rustc 1.95.0, ThinLTO, overflow checks, jemalloc global allocator) gives
  both functions at the node's size. Outside relocation fields every byte equals the node (`verify.py`). Of the 9
  relocations in each function, 5 resolve to equal objects (btree `VacantEntry::insert_entry`, `VecDeque<u64>::grow`
  through the GOT, `Option::expect_failed`, the panic string and the Location). The other 4 go to functions this
  build compiles to other bytes (`L1Map::entry`, `L1Map::remove` twice, `VecDeque::insert`).
  The relocation values come from the compiled objects; verify.py checks each one against the node afterwards.
- Two builds in fresh directories give identical objects (offline.log).
- Negative controls (`controls.py`, one edit each, same build): matching on `self.map.entry(k)` directly in
  `insert` instead of through the `put` helper, an `#[inline]` hint on L1Map `VacantEntry::insert_entry`, and
  dropping the upstream `up::push` root. offline.log gives each control's sizes and whether it still lands.

## Inferences

- The owner is consensus: both callers are consensus code and pass Locations in `node/src/consensus/`.
  The type name `Recent` and the helper names `put` and `trim` are ours.
- `K = u64` in both instances. `V` is a 32-byte value in `0x2cacdb0` (`[u64; 4]` here) and a 12-byte, 4-aligned
  value in `0x2cad590` (`[u32; 3]` here). The real value types are not established. Any type with the same
  size, alignment and copy pattern would give these bytes.
- In #115 the Entry temporary is dead before both trim loops (its stack slot at rsp+0 is reused). Taking the entry
  inside a helper that gets inlined does that. A direct match in `insert` keeps the Entry alive and moves it to
  another slot.
- The key is cloned for the entry call and moved into the deque (`self.put(k.clone(), v)`, then `push_back(k)`). For `u64` this makes no difference to the bytes. In the third instance below, the node copies the key field by field (4 + 16 + 8 bytes, skipping the padding) into the entry argument and as one 32-byte move into the deque, which is what a tuple `clone()` followed by a move gives.
- `VecDeque<u64>::grow` is called through the GOT, so the node takes it from an upstream crate. The `up` crate
  here only stands in for that.

## Build devices (not claims about the node's source)

- `src/l1_map.rs` is `src/node115-base/src/l1_map.rs` without the `#[inline(always)]` on
  `VacantEntry::insert_entry` (with an `#[inline]` hint the bodies come out at 614 and 611 B; control in offline.log). The
  `into_mut` bounds check is pulled from `src/base/src/l1_map/entry.rs` with `include!`. That only pins the
  node's Location coordinate (line 64, column 17); the original file contents are unknown. build.sh remaps the
  `src/bin/..` prefix so that the path reads `base/src/l1_map/entry.rs`.
- Each instance is its own bin crate (`src/bin/hashes.rs` and `src/bin/small.rs`, which both `include!` `src/common.rs`).
  Built in one crate, the two instances partition differently and both come out smaller (614 and 611 B in scratch builds).
- Function-pointer statics keep `L1Map::entry` and `L1Map::remove` out of line, as in the node.

## Unknowns

- The third instance of this shape, `0x2cad030` (766 B, K = `([u8; 20], u64)` passed by pointer, 32-byte V,
  `node/src/consensus/mempool.rs:517:47`), is not matched. The same source gives 595 B (L1Map `insert_entry`
  stays out of line). With an `#[inline]` hint it gives 756 B: the key copies are equal, but the Entry fields are loaded into registers before the branch, where the node loads them in each arm. These were scratch trials and are not in offline.log.

## Reproduce

```
P=research/work-items/RE-012-node115-consensus-recent-insert
python3 -B $P/verify.py
sh $P/build.sh NEW_DIRECTORY
for b in hashes small; do
  PYTHONPATH=$P python3 -B $P/extract.py "NEW_DIRECTORY/target/release/deps/$b-*.rcgu.o" OUT_$b $(cat $P/$b/addresses.txt)
done
python3 -B $P/controls.py ANOTHER_NEW_DIRECTORY
python3 tools/run_tests.py --only tests/test_consensus_recent_insert_115.py
```
