# RE-001 #3914 · Quorum search of the vote tracker: 0x5373e40, 0x5374b70 and copies 0x28aa370, 0x28ab0a0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: what does the 3,363-byte body in front of the single-event vote functions compute?

## Result

| FDE | Bytes | Raw equal | Outside 34 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x28aa370,0x28ab093) | 3,363 | 3,231 | 3,227/3,227 | matched |
| [0x28ab0a0,0x28abdc3) | 3,363 | 3,231 | 3,227/3,227 | matched, same compiled body |
| [0x5373e40,0x5374b63) | 3,363 | 3,232 | 3,227/3,227 | matched, same compiled body |
| [0x5374b70,0x5375893) | 3,363 | 3,232 | 3,227/3,227 | matched, same compiled body |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 4 codegen units, no registry
dependency. [check.py](check.py) compares the complete FDEs, resolves every field, requires one name per place and one place
per name within a copy, and that changing one unmasked byte fails. [test_packet.py](test_packet.py) repeats this on the
committed bodies. [offline.log](offline.log) has two builds with empty cargo homes and equal output.

**One option is not the default:** `-C llvm-args=-import-instr-limit=70` (LLVM: 100). With 100, ThinLTO imports and inlines
the 554-byte `btree_map::Iter<Hash, Voters>::next`, which is a call in all four copies. Why it stays a call in #115 is open.

**No callee is credited.** windows.json lists each compiled callee against the function its call reaches. The stake test,
the set collections, the deque clones, the row iterator, the vector drop and `grow_one` are stand-ins or differ.

## Observations

* Arguments: result slot, tracker, validator set, reference to a set of 20-byte keys. The result is a `Vec` of 104-byte rows.
* The map at tracker+0x18 is walked through 0x4e18e60 (0x262e100). A value whose byte at +0x20 is 0 is skipped.
* Each remaining value starts with an `L1Map` with 96-byte deque rows: a 32-byte key and two `L1Map`s at +0x20 and +0x40.
* For such a row the 32-byte keys of the first map are collected into a set and given to 0x36c7f70 with the u64 at
  validator set+0x58. If that is true, the 20-byte keys of the second map are collected too.
* The second set passes if the f64 at tracker+0x38 is 0.0, or if the number of its keys contained in the fourth argument is
  greater than that number times the length of the fourth argument.
* On the first row that passes, byte +0x20 of the value becomes 0 and the row's key is copied behind it, both maps are
  cloned, and (u64 map key, 32-byte key, two maps) is pushed. The search goes on with the next value.

## Inferences

* These are votes per u64 key and claim hash that become agreed once a stake quorum and a share of a user set signed.
  The byte at +0x20 is the tag of a two-state value like `Result<Hash, ()>`. Names are ours.

## What the match depends on

* The skip test. As `is_err()` it is a comparison with zero, which LLVM weighs 3:5. As `if let Ok(_)` it is a truncation to
  one bit, weighed 1:1. The weights round the frequency of two landing pads (clone of the first and of the second map)
  differently and so decide which comes first: 2 bytes.
* The instruction of that test. A truncation prints as `cmp 1; jne` when the next block in the IR is the loop body, else as
  `cmp 0; je`. The loop has to leave (`is_none()`) before it unwraps the item, so that the exit lies in between.
* The skipping loop is an iterator of its own. Written into the outer loop, its `next` shares a landing pad with the first
  clone, and the body is 2 bytes short.
* `filler!` functions of set sizes: they decide how rustc splits the harness into units. Without any one of them, other
  callees are inlined.

## Limits

Unwind data is not compared. Field order is fixed with repr(C). The contents of the 72-byte map values, tracker+0..0x18 and
validator set+0..0x58 are not read here. The functions 0x537aa60 and 0x537b870 (3,591 bytes) have another body.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-vote-quorums/check.py
python3 -B research/work-items/RE-001-i3914-vote-quorums/check.py --rebuild work/vq
python3 -B -m unittest research/work-items/RE-001-i3914-vote-quorums/test_packet.py
```
