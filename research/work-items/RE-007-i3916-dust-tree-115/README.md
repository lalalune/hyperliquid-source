# RE-007 #3916 · Dust collection across the 32-token boundary

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Risk and exchange (#3919). Reference 911a0560a9c78be3729229187cec925d156ca152.
Addresses are ELF VAs with exclusive ends.

## Observation

The [original collection replay](../RE-008-node115-begin-block-spot-dust-gather/README.md)
used a deque of users and up to five tokens per row. Those rows became
deques before removal. The new synthetic trees reach both the group
iterator and the second lookup's tree removal in one call.

One user holds tokens 0 through n − 1. All others have just the selected
token. In each row below the group has 33 users, its ninth user has the
large balance map, and the price is 1,000,000. The group amounts are
ignored. They are all zero on the first pass and descend from u64::MAX on
the second.

| n | Requested token | Removal | Remaining | Final representation | System credit |
| ---: | ---: | --- | ---: | --- | ---: |
| 31 | 8 | Ring | 30 | Deque | 668 |
| 32 | 8 | Tree | 31 | Deque | 668 |
| 32 | 32 (absent) | Tree | 32 | Tree | 552 |
| 33 | 8 | Tree | 32 | Tree | 668 |

At 31 entries the initial entry lookup already converts the row.
At 32, a hit goes through tree removal and then conversion. A miss
inserts a zero entry and removes it. All 32 original entries survive
on that path. The 31-entry tree is a deliberately supplied input.
The comparison does not establish that normal replay would persist it.

## Evidence

[verify.py](verify.py) interprets 0x3bfc7e0..0x3bfcf57. It uses the
original harness's exchange builder, allocator and libc models, alert
and panic handling, and state readers. It extends the synthetic input
area for 48 token descriptions. Node captures are read only as data.

- The group has four leaves and three separators in the root. The
  call at 0x3bfc9c8 enters 0x37c4430..0x37c4644, which returns the
  address key from +96 with stride 20. Amounts start at +8 with stride
  eight, the length is at +318 and children start at +320. The replay
  checks the returned keys in order and compares all five nodes and
  the argument header before and after.
- Token trees hold eight-byte keys and 24-byte balances. The call at
  0x3bfcc10 reaches 0x3902db0..0x3902f2a. After removal, the compare
  at 0x3bfcd5b and unsigned branch at 0x3bfcd5f skip conversion when
  the count is greater than 31. The conversion reaches 0x3dbe740.
- Each run checks all retained balances, the credit at the system
  address, records, fees, allocation ownership, metadata and exchange
  bytes outside the changing maps. The call ordering and field names
  use the earlier reconstruction. The initial trees are test inputs.

[cases.tsv](cases.tsv) covers 31, 32, 33, 40 and 47 initial balances.
The token is the first key, one of three separators, the last key or
a missing key. The large row occurs at the first, ninth or last position
of a group of 32, 33 or 47. The 90 combinations run twice each.
Of the 90, 18 convert before removal, 15 after it, and 57 stay trees.

[The Rust test](../../../src/exchange/tests/dust_tree_115.rs) checks
every user and record through `gather_dust_to_system`. That public
API uses logical balance maps. It also checks the underlying entry,
removal and iteration operations separately using `node115_base::l1_map`,
including both the intermediate and final representations. Rust's
internal B-tree shape is not compared to the synthetic node shape.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Rust 1.95.0
and the pinned inputs, run offline.

```sh
p=research/work-items/RE-007-i3916-dust-tree-115
sha256sum -c "$p/MANIFEST.sha256"
unshare -Urn python3 -B "$p/verify.py"
unshare -Urn cargo +1.95.0 test --offline --locked --message-format short \
  --manifest-path src/exchange/Cargo.toml \
  --test begin_block_spot_dust_gather_115 --test dust_tree_115
```

Changing the threshold byte at 0x3bfcd5e to 30 or 32 changes the
representation while preserving the credit of 668 in both controls.
Changing the add operand at 0x3bfcadc changes the credit itself.
All changes are in interpreter memory only.

These cases stop before order placement. The initial record map is
empty. This does not cover taller trees, all failure exits, the original
source types or code identity. No window or gate is added. Next check
the system credit when its own token record set crosses a leaf boundary.
