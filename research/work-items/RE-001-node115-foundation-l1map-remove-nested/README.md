# RE-001 node #115: L1Map removal for wide rows (partial)

Issue #3906. Node #115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** Two complete .eh_frame FDEs with no registered window equal Rust 1.95.0 ThinLTO functions outside their
relocation fields (751 bytes, 8 relocation fields, all resolved consistently; exception tables equal):

| Start | Bytes | Function | Component |
| --- | ---: | --- | --- |
| 0x4dde7e0 | 433 | L1Map::remove, 272-byte row, zero-sized key | foundation |
| 0x243dd70 | 318 | BTreeMap::remove, 32-byte key, 376-byte value with a capacity niche | consensus, dependency rust-alloc (only caller 0x2e1da10, node/src/consensus/mempool.rs per the owner table) |

Types are layout stand-ins (src/bin/l1map_operations_pod.rs, l1map_operations_k32.rs). A match fixes the layout, not
the type or its name.

## Observation that changes the source

0x4dde7e0 (272-byte rows) and 0x4ddf0e0 (408-byte rows) call BTreeMap::remove and return; neither calls
from_iter, so they never turn a small tree back into a ring after a removal. The insert packet's
L1Map::remove demotes below a fixed 32 rows. src/l1_map.rs here is that file with one change: removal demotes below
ENTRY_LIMIT / 2, which is 32 below 272-byte rows (no change there) and 0 from 272 bytes on, where the tree then
always stays a tree. This is also what src/node115-base/src/l1_map.rs already does.

The zero-sized key shows in 0x4dde7e0 as a binary search with no key comparison at all. The value starts with a
word that holds 135 values (an absent row reads 0x87); Tag135 is the stand-in.

## Negative results (offline.log, sizes.py)

- 0x4ddf0e0 (385 B; 32-byte key compared by memcmp in its binary search 0x57fb730, value with a capacity niche):
  ours is 658 B because BTreeMap::remove is inlined into L1Map::remove; #115 calls it (0x51d6cd0).
- 0x4dddf70, 0x4ddf7e0, 0x4ddfdc0 (579 B each; 56-byte rows whose value is itself an L1Map with 112-byte rows, as
  the value drop 0x4df0c50 shows): ours is 1051 B, again with BTreeMap::remove inlined (negative control
  l1map_operations_nested20.rs).
- Exploratory builds not kept in this packet (no stored output, so no numbers here): a probe with only the two
  L1Map::remove callers inlined everything; adding a direct BTreeMap::remove caller did not keep it out of line;
  the bytes20 company of RE-001-node115-alt-l1map-ops did not either. In #115 BTreeMap::remove has one caller and
  still is its own function with the entry removal inlined, which points at the codegen-unit split
  (RE-012-node115-tcp-write-polls/cgusim.py) rather than at the types.

This packet closes no gate.

## Method

rebuild.py reuses RE-001-node115-alt-l1map-ops/rebuild.py (and through it RE-001-node115-alt-l1map-rows): each file in
src/bin is compiled alone with cargo +1.95.0 --release (ThinLTO, overflow checks, jemalloc), every function at least
150 bytes long is compared with every free FDE of the same length, and a hit must agree outside relocation fields,
in its exception table and in the destination of every relocation. Nothing is executed.

## Reproduction

    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-nested/rebuild.py --build DIR --discover
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-nested/rebuild.py
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-nested/sizes.py DIR
    python3 tools/run_tests.py --only tests/test_foundation_l1map_remove_nested_115.py

The first command fails if a stored body changes; with --write it refreshes records.json and bodies.bin.
register.py writes research/byte-windows/foundation-l1map-remove-nested.json and pins the evidence.
