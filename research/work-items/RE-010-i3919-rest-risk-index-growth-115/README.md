# RE-010 #3919 · Does the #115 resting-margin update survive growth of its two indices?

- Component ID: exchange (`src/exchange/src/perp_rest_risk.rs`), follow-up to
  [perp-rest-risk](../RE-010-node115-exchange-perp-rest-risk/), which replayed
  one user with at most one row and left "resizing" outside its result.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `265a9c2d14` (main, 2026-12-23).
- Claim status: observation for the #115 bytes and the interpreted vectors;
  inference for the container type (see Evidence) and for reachability.
- Scope included: the rest entry `0x44875a0`, the margin update `0x4483bb0`,
  and the growth arms of the two inserts it calls: user rows through
  `0x3ec8f90` and asset rows through `0x3ec5ea0`. Excluded: the release and
  fill callers, row removal, the same-size rehash, allocation failure, and
  any reader that walks the index in order. The binary was parsed and
  interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-rest-risk-index-growth-115/verify.py \
  | diff -u research/work-items/RE-010-i3919-rest-risk-index-growth-115/offline.log -
```

Python 3, `tools/x86_115.py`, Rust 1.95.0 with the vendored offline
dependencies. `--target-only` skips the Rust replay. `--save` rewrites
`vectors.tsv` and `records.json`. Build output goes to `work/`.

## Evidence

Clearinghouse `+0xa8` is an index of users. Each 0x70-byte user row starts
with an index of 72-byte asset rows, then the aggregate at `+0x48`, the user
hash at `+0x50` and the address at `+0x58`. Both indices have the same header:

| Offset | Field |
|---|---|
| `+0x00`, `+0x08`, `+0x10` | row vector: capacity, pointer, length |
| `+0x18`, `+0x20` | slot table: control bytes, slot count minus one |
| `+0x28`, `+0x30` | slots left before growth, rows in the table |
| `+0x38`, `+0x40` | two hash seeds |

A slot holds a row number, stored below the control bytes at
`control - 8*(slot+1)`. Rows are appended at the end of the vector.

Already established elsewhere and reused here:
[unique-payload-link](../RE-002-node115-indexmap-unique-payload-link/) matched
`0x3ec8f90` byte for byte to indexmap 2.10.0 with hashbrown 0.15.2 and paired
it with grow slot `0x64e6248` and rehash slot `0x64e6250`;
[hashbrown-reserve-link](../RE-002-node115-hashbrown-reserve-link/) covers the
table cleanup `0x3ddd030`; [agent-tree-inserts](../RE-001-agent-tree-inserts/)
describes `0x43bd550`. No earlier packet names `0x3ec5ea0`, `0x3edd8e0` or
`0x3ee4340`; here they are tied to the same container only by this layout and
the behaviour below. New in this packet is the replay of these arms inside the
resting-margin update, with its rows and aggregate.

The two growth decisions in the asset insert `0x3ec5ea0` (the user insert
`0x3ec8f90` has the same shape with 0x70-byte rows):

| What is full | Test | Action |
|---|---|---|
| Slot table | slots left is 0 and the chosen slot is empty, not deleted | `call [0x64e6350]` → `0x3edd8e0`: new table of twice the slots, every row number re-placed by its stored hash, old table freed by `0x3ddd030` |
| Row vector | length equals capacity | `0x3ec6096..0x3ec60d5`: new capacity is twice the length, capped at `0x1c71c71c71c71c7` rows; `0x43bd550` reallocates through `[0x64df588]` |
| Row vector, 0 or 1 rows | `cmp rax,1; jbe` at `0x3ec60b1` | exact fit: capacity becomes length plus one |

Slot tables hold 3, 7, 14, 28 rows for 4, 8, 16, 32 slots. Starting from an
empty index, single insertions give this schedule, identical for both
indices (rows are 72 or 0x70 bytes; a table of `n` slots is `9n+16` bytes):

| Row being added | 1 | 2 | 3 | 4 | 5 | 8 | 9 | 15 | 17 | 29 | 33 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Vector capacity after | 1 | 2 | 4 | 4 | 8 | 8 | 16 | 16 | 32 | 32 | 64 |
| Slots after | 4 | 4 | 4 | 8 | 8 | 16 | 16 | 32 | 32 | 64 | 64 |

What `0x4483bb0` does across a growth step, in all 183 vectors:

1. Earlier rows are moved byte for byte and keep their order. The new row is
   last.
2. After each insert the row address is rebuilt from the vector pointer in
   the index header: the user row at `0x4483d7c..0x4483d84` and the asset row
   at `0x4483e56..0x4483e66`. The row and the aggregate therefore land in the
   moved vectors. Their values follow the parent packet's arithmetic.
3. Every earlier key is still found through the slot table, and a second
   order on the same asset updates its row in place with no allocator call.
4. A new user's asset index starts empty (capacity 0, the shared empty
   control group at `0x450150`) and grows on its own schedule; adding a user
   never touches another user's rows.

Deleted slots, laid out by hand (no replayed removal produces them here):

- First slot of the new key is deleted, 0 slots left: the slot is reused, no
  growth (2 of 2).
- First slot is empty, deleted slots fill the rest of the capacity, 0 slots
  left: with more than half the capacity in use after the insert, the table
  doubles and the deleted marks are gone (2 of 2). With half or less,
  `0x3edd8e0` enters its same-size rehash and the interpreter stops at
  `0x3edda69` (2 of 2).

## Implementation and comparison

No Rust change. The reconstruction keeps the two indices as `BTreeMap`s, which
have no capacity. `src/exchange/tests/perp_rest_index_growth_115.rs` replays
the two chains on one `Exchange` each and compares, after every order, the
reply, the user count, the acting user's row count and aggregate, and an
FNV-1a fingerprint of every user and row in key order:

- one new user resting on 40 perpetuals in a shuffled order, then again on
  each with the other side (80 orders);
- 40 new users resting on perpetual 0, then each on perpetual 1 (80 orders).

All 160 agree. Changing one fingerprint digit or one aggregate in
`vectors.tsv` fails the matching test. The 23 boundary vectors start from
laid-out rows with arbitrary keys and are checked in `verify.py` only.

Controls on the #115 code: 14 one-byte changes to growth instructions (the
doubling, the row size, the exact-fit test, the half-capacity test, the slot
tag, the stored-hash offset, the freed size, the smallest table size, and the
user-row sizes on append and on rehash) each stop the replay or fail a check.
Boundary vectors pair each limit with the case one row below it.

## Results and limitations

| Measure | Result |
|---|---|
| Vectors interpreted in #115 | 183 (160 chained, 23 boundary) |
| Allocator calls seen (allocate, reallocate, free) | 104, 59, 18 |
| Earlier rows intact and still found after growth | every vector |
| Rust agrees, reply and whole index in key order | 160 of 160 chained |
| Instruction mutations detected | 14 of 14 |
| Same-size rehash replayed | 0 of 2, interpreter stops at `0x3edda69` |

- Allocation is modelled: a bump allocator, a copying reallocation and a
  size-checked free. The three entries are bound to their relocation slots
  (`0x64df480`, `0x64df588`, `0x64df4a0`), not interpreted. Failure of an
  allocation is not modelled: the `je` after each `0x43bd550` call
  (`0x3ec60df`, `0x3ec92be`) is never taken. Its target is the exact-fit arm,
  which the vectors enter only from the 0-or-1-row test.
- The calls at `0x3ec6117` and `0x3ec933a` (slots `0x64e6348`, `0x64e6248`)
  are not entered in any vector. Each sits behind a test that the new
  capacity still equals the row count (`cmp r15,rbx` at `0x3ec60f5`,
  `cmp rdx,rbp` at `0x3ec932e`).
- The same-size rehash needs an instruction `tools/x86_115.py` does not
  decode. The tool is pinned by other packets and is not changed here.
- The thread-local seed pair read at `0x4483d26` is supplied by the harness,
  as in the parent: 123 and 987, with the first seed raised by one per new
  user to follow `inc qword fs:[rbp]` at `0x4483d2b`. Real seed values are
  not known, so slot positions in the vectors are not the node's.
- The chains use users with no account, so every row has position 0 and the
  default leverage 20. Row arithmetic with positions is the parent's result.
- Rows keep insertion order in #115 and key order in Rust. No reader that
  depends on the order is identified here, so this is recorded, not claimed
  as a difference.
- Reachability: the chained states are produced by the replayed entry itself,
  from an empty index, one admitted resting order at a time. A user reaches
  the first slot-table growth with a fourth resting perpetual.
- The padding after the u32 leverage in a new row is never written by
  `0x4483dfa` and is masked in the comparison.
- No progress gate is requested.

Next question: which #115 function removes a row when its last order is
released (`0x4718140` in the release path), and does it move the last row
into the gap?
