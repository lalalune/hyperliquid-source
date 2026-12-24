# RE-001 #3914 · Bridge vote tracker, end of one event: 0x53758a0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Question: what does the function that both `bridge2.rs` vote pruners
(0x5afedf0 and 0x5aff7c0) call for each expired event do?

## Result

| FDE | Bytes | Raw equal | Outside 25 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x53758a0,0x5375f9c) | 1,788 | 1,695 | 1,688/1,688 | matched |

[harness](harness/) is independent Rust, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, default codegen
units, prefixed jemalloc. [check.py](check.py) compares the complete FDE, requires that each compiled name leads to
one #115 address and each address to one name, and that changing one unmasked byte fails.
[offline.log](offline.log) has the rebuild.

Of the callees, 0x4d38b00, 0x57f96f0, 0x51dc470, 0x5242510, 0x53d9300 and 0x1680cab equal what the harness compiles,
outside fields. 0x4de0010, 0x5345700, 0x585b2c0, 0x5250060 and 0x5b75fb0 **differ** here: the harness inlines more
into them. All but 0x5b75fb0 have matches in other packets. No callee is credited here.

## Observations

* Arguments: result slot, tracker, 64-byte event key, reference to a reference to the validator set.
* 0x4de0010 removes the key from the map at tracker+0x18. Absent (tag 2): the result is None.
* The removed 72-byte record is an optional 32-byte key (tag 0 means present) and an `L1Map` from such keys to
  64-byte rows. The users of a row are an `L1Map` of 20-byte keys at row+0x20.
* If the key is present and has a row, its users are collected into a `BTreeSet` (0x5345700). That set is the result.
* The record is then moved, and the same lookup and collection run a second time on the moved copy.
* If the f64 at tracker+0x40 is not zero and the validator set is not empty, the validators outside the set are
  collected into a vector (0x5b75fb0). `threshold >= 1.0 - missing / validators` picks between two ways to free it.
  Nothing else uses the vector or the comparison.

## Inferences

* The second half is an inlined helper that takes the record by value and returns `Option<Vec<Address>>`, which the
  node drops: one side frees through a test for "capacity 0 or the niche of None" (`cap * 2 == 0`), the other
  through a plain capacity test.
* Names are ours. "Agreed claim", "voters" and "threshold" follow from the use.

## What the match depends on

Useful for other near misses.

* Order of the stores of a 72-byte move (0x5375ad9): the instructions are the same, but their order follows the
  LLVM lifetime markers around the memcpy. With a marker for another temporary between the move and the next load the
  first store comes last. The target has none there, so the key is read before the temporary for the set exists:
  two `let ... else`, not one helper that does both.
* `votes.agreed.as_ref().ok()` gives `test byte, 1`. A `match` on the field gives `cmp qword, 1`.
* `iter().cloned().filter(..)`, not `filter(..).cloned()`, fixes two registers.
* `then_some` keeps the vector in one slot. `if .. {Some(v)} else {None}` copies it.
* Called through a pointer. As a private function with direct callers its reference arguments are promoted.
* Users of `BTreeSet<Address>` by value elsewhere (build device) decide that its drop is inlined.

## Limits

Unwind data is not compared. Field order is fixed with repr(C) in the harness. The 32 bytes before the user map in a
row, tracker+0..0x18 and tracker+0x38 are not read here.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-bridge-vote-finish-53758a0/check.py
python3 -B research/work-items/RE-001-bridge-vote-finish-53758a0/check.py --rebuild work/bv
```
