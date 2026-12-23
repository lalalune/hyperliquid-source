# RE-001 · #11362 · OrderCore description field ownership

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Only this
subdirectory is in scope. All addresses below are ELF VAs.

## Result for the controller

The historical owners table leaves 0x260ef80..0x260f101 unknown (385 bytes,
FDE 0xd2ecf4). Propose **rmp-serde field adapter, orderbook specialization**
for this one extent. Inventory it once as a dependency with orderbook context.
The exact generic symbol and upstream version for this instantiation are
inferred. No new compiler window or gate is requested. The two comparison
extents 0x44fb490 and 0x520b570 already have orderbook windows. Keep their
type context even where the latter also occurs in the action-wire inventory.

RE-001-node115-l1-order-writers/delta.tsv already identifies the parent and
lists the edge. RE-002-node115-p11-relationships-field compares its adjacent R
writer. The new evidence resolves the d writer itself, including its separate
payload path, by joining its own type argument, indexed data and helper calls
to two independently registered variants. No caller vote is required.

## Observations

* 0x25dd264 passes the field at +0x48 after a zero skip. At 0x260ef8e the
  serializer byte +11 gates writing one byte d (0x5f155b). Nonzero enables
  the key. Failure of write_str at 0x260efa3 returns the high-bit sentinel
  and the two helper words without reading the discriminant.
* 0x260efae reads a qword tag. The signed i32 table at 0x5f12fc is relative
  to the table base. All eleven destinations are instruction starts. The
  order is l m T t S s v d b w z. The case count comes from the existing
  RE-004-i3908-p02g-order-core-pretty/harness/l/src/book.rs OrderDescription
  schema and the two other dispatches. No range check occurs here.
* Ten cases join at 0x260f0d7 to write one byte via 0x25e8750. Return tag
  2 yields 0x8000000000000004, other tags retain the error pair and sentinel.
  Case 9 at 0x260f008 instead passes payload +8, index 9, length 16 and
  OrderDescription (0x4508a0), plus w of length one to the registered
  serialize_newtype_variant at 0x2278ae0. This constrains the meaning of w
  independently of the adjacent text. The two 505-byte adapters inline the
  single-entry map, w and integer writes. They differ in code shape.
* dispatch.log retains full bytes and linear Capstone listings of the three
  adapters, parent call slices, FDE hashes, registered helper labels, raw
  tables and resolved byte addresses. The replay follows each table entry
  to the first RIP-relative RSI/R9 literal. Manual inspection of the listings
  verifies the arguments and shared suffixes. This is a bounded comparison
  of 33/33 tags, with swapped entries and a mid-instruction destination
  rejected in all three tables. No extrapolation to invalid enum values.

## Offline replay

From repository root on Linux x86-64 with Python 3.12.3 and Capstone 5.0.7

```sh
d=research/work-items/RE-001-node115-function-owners/order-core-rmp
python3 "$d/replay.py" > work/description-replay.log
cmp "$d/dispatch.log" work/description-replay.log
```

Uses the repository .eh_frame decoder, .text offset VA minus 4096 and
.rodata offset equal to VA for this digest. Static only. No source build,
normalization, helper rebuild, indirect caller census, relocation closure
or whole-ELF comparison. Next compare all three enclosing OrderCore writers
and check the optional field guards and remaining external calls.
