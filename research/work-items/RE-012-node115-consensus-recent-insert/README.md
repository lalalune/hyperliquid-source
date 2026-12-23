# RE-012 · Consensus Recent<K, V>::insert over L1Map (0x2cacdb0, 0x2cad590, 0x2cad030)

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `consensus`. Three windows, 2,023 bytes in all: `0x2cacdb0` and `0x2cad590` were registered by the
first version of this packet (1,257 B, now rebuilt from the revised source), `0x2cad030` (766 B) is new.
It changes no gate.

## Observations (committed output: offline.log, hashes/, small/, addrs/records.json)

- `0x2cacdb0` (630 B), `0x2cad590` (627 B) and `0x2cad030` (766 B) are one generic method in three instances.
  Each has one direct caller, which passes a `core::panic::Location` in `rcx` that the callee never reads, so the
  method is `#[track_caller]` (`callers.py`): `0x2e20035` passes `node/src/consensus/mempool.rs:826:44` to
  `0x2cacdb0`, `0x2e1023a` passes `node/src/consensus/state.rs:682:39` to `0x2cad590`, `0x2e17a00` passes
  `node/src/consensus/mempool.rs:517:47` to `0x2cad030`.
- Layout of `self`: `VecDeque<K>` at +0, the node `L1Map<K, V>` at +0x20, the limit at +0x40. The body calls
  `L1Map::entry`, then either overwrites an occupied value through one shared bounds check (`Out of bounds access`,
  Location `base/src/l1_map/entry.rs:64:17` at `0x642faf0`) or inserts (btree `VacantEntry::insert_entry` out of
  line, the sorted-deque insert inlined) and pushes the key. Then it pops keys and calls `L1Map::remove` while
  `keys.len() > limit`. The trim loop appears twice, once after each arm.
- `src/` and `up/` built with `build.sh` (rustc 1.95.0, ThinLTO, overflow checks, `codegen-units = 16`, jemalloc
  global allocator) give all three functions at the node's size. Outside relocation fields every byte equals the
  node (`verify.py`). Of the 9 relocations in each function, 6 resolve to equal objects (`L1Map::entry`, btree
  `VacantEntry::insert_entry`, `VecDeque<K>::grow` through the GOT, `Option::expect_failed`, the panic string and the
  Location). The other 3 go to functions this build compiles to other bytes (`L1Map::remove` twice,
  `VecDeque::insert`). The relocation values come from the compiled objects; verify.py checks each one against the
  node afterwards.
- Two builds in fresh directories give identical objects (offline.log).
- Negative controls (`controls.py`, one edit each, same build; offline.log gives sizes and whether each instance
  still lands): a `put` helper instead of matching on `self.map.entry(k.clone())` in `insert`, `self.map.remove(&k)`
  instead of `self.map.remove(&{ k })`, an `#[inline]` hint on L1Map `VacantEntry::insert_entry`, and no upstream
  `push` roots. For the two `u64` instances the first two edits change no byte.
- In scratch builds without `codegen-units` in the profile (cargo default) `0x2cad030` came out at 586 B; with
  `codegen-units = 16` set explicitly it is 766 B. Not in offline.log; the profile pins the setting.

## Inferences

- The owner is consensus: all callers are consensus code and pass Locations in `node/src/consensus/`.
  The type name `Recent` and the helper name `trim` are ours.
- `K = u64` in two instances and `([u8; 20], u64)` (layout 20 + 4 padding + 8) in `0x2cad030`. `V` is a 32-byte
  value in `0x2cacdb0` and `0x2cad030` (`[u64; 4]` here) and a 12-byte, 4-aligned value in `0x2cad590` (`[u32; 3]`
  here). The real key and value types are not established. Any type with the same size, alignment and copy pattern
  would give these bytes.
- The key is cloned for the entry call and moved into the deque. In `0x2cad030` the node copies the key field by
  field (4 + 16 + 8 bytes, skipping the padding) into the entry argument and as one 32-byte move into the deque,
  which is what a tuple `clone()` followed by a move gives.
- In `0x2cad030` the popped key is stored twice (to the slot that then receives the `remove` result, and to the
  slot passed as the key). A key moved into a fresh temporary (`&{ k }`) gives that; `&k` stores it once.
- `L1Map` lives in an upstream crate (its Location path `base/src/l1_map/entry.rs` names a `base` crate). With it in
  the `up` crate, `L1Map::entry` compiles to the node's bytes and the small L1Map `VacantEntry::insert_entry` is
  inlined into `insert` only after linking, as in the node.
- `VecDeque<K>::grow` is called through the GOT, so the node takes it from an upstream crate. The `push` and
  `push2` functions in `up` only stand in for that.

## Build devices (not claims about the node's source)

- `up/src/l1_map.rs` is `src/node115-base/src/l1_map.rs` without the `#[inline(always)]` on
  `VacantEntry::insert_entry`. The `into_mut` bounds check is pulled from `up/src/base/src/l1_map/entry.rs` with
  `include!`. That only pins the node's Location coordinate (line 64, column 17); the original file contents are
  unknown. build.sh remaps the `up/src/` prefix so that the path reads `base/src/l1_map/entry.rs`.
- Each instance is its own bin crate (`src/bin/hashes.rs`, `src/bin/small.rs`, `src/bin/addrs.rs`, which all
  `include!` `src/common.rs`). Built in one crate, the instances partition differently and come out smaller.
- Function-pointer statics keep `L1Map::entry` and `L1Map::remove` out of line, as in the node.

## Reproduce

```
P=research/work-items/RE-012-node115-consensus-recent-insert
python3 -B $P/verify.py
python3 -B $P/callers.py 2cacdb0 2cad590 2cad030
sh $P/build.sh NEW_DIRECTORY
for b in hashes small addrs; do
  mkdir OUT_$b
  PYTHONPATH=$P python3 -B $P/extract.py "NEW_DIRECTORY/target/release/deps/$b-*.rcgu.o" OUT_$b $(cat $P/$b/addresses.txt)
done
python3 -B $P/controls.py ANOTHER_NEW_DIRECTORY
python3 tools/run_tests.py --only tests/test_consensus_recent_insert_115.py
```
