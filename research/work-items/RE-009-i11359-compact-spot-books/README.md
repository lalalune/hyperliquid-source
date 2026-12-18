# RE-009 · #11359 · Reduce spot book levels, queues and dense account indices

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 2 at +0x3ad8 jumps through 0x5967d80 to vector visitor
0x5aba6e0. The 288-byte record visitor 0x5968690 uses eight children.

| byte offset | observed layout |
| ---: | --- |
| 168 | two 32-byte sides sharing one map destination, plus count two |
| 0 | dense 24-byte rows with qwords at +8 and +16 |
| 56 | one-child wrapper around a dense 160-byte address table |
| 128 | vector of 272-byte records, then two qwords |
| 272 | raw qword |
| 232 | 112-byte address rows, value at +24 |
| 264,280 | separate (qword, unit) pairs |

0x5869e80 first descends an additional single-child destination in
the array. It visits both sides through 0x4d9e340. The count child
of that map records **two lengths per book**. Each 136-byte level has
a qword key and six value children at +0,+16,+80,+48,+32,+112 relative
to the value at +8. The three options use explicit tags, the inner map
uses 24-byte rows, and the 32-byte queue visits time before the pair.

The dense address table uses the key at +136 and two 32-byte index
tables at +0 and +56. These use opposite projections of the 16 bytes
at +0 and qword at +24. All four dense tables require the iteration
length at +16 and reported length at +48 to agree. The separate
address map visits a qword set, queue and inner map for each account.

The test compares the complete stream tree of two materialized books,
including both nonempty sides, a nonempty level queue and map, three
option combinations, both dense indices, and a wrapped account queue.
It checks twelve short allocations and malformed counts, tags and nodes.
Only ring maps and single-leaf account sets are admitted. The 272-byte
vector element at 0x59689e0 and the 224-byte inner account row containing
0x59d7fe0 remain unresolved. Nonempty instances of either keep the slot
unavailable. Empty instances contribute their actual count streams.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-spot-books
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
