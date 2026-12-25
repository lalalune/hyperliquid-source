# RE-001 #3914 · Global vote, tracker add: 0x5378220

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends. Component l1-shared.
Question: what separated the 10,305 byte candidate of RE-010-node115-vote-tracker-add-5378220 from this function?

## Result

| FDE | Bytes | Raw equal | Relocation fields | Jump table cells | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| [0x5378220,0x537aa59) | 10,297 | 9,921 | 100 (400 B), all resolved | 167/167 equal | matched outside the fields |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, default codegen units, no
registry dependency, no LLVM option. [check.py](check.py) compares the compiled function with the complete FDE, resolves
every field, requires one name per place and one place per name, compares each jump table cell with the target's, and
requires that changing one unmasked byte fails. The same source also gives 0x368acd0, 0x368b9d0 and 0x368e2e0, matched
before; each build checks them as controls, they are not credited here. [offline.log](offline.log) has two builds with
empty cargo homes and equal output.

**No callee is credited.** windows.json lists each compiled callee against the function its call reaches. Many are
stand-ins and differ; 0x64a7f08 (a panic location) differs too, since line numbers and paths of the harness are its own.

## Observations

* The jump table over the vote variants has 137 cells. In the target the arms of variants 55, 56 and 61 test a bool first
  and then a u64 (55, 61) or a 20-byte address (56). The u64 tail of 55 and 61 is shared.
* The earlier candidate already had the right variants. It differed in the signer split, the result block and the order
  of the arms.

## What the match depends on

* Signers and items are `Copy`, the signer chain is written in the `for` header, and the add returns a struct with the
  digest and both vote maps (from RE-001-i3914-deposit-vote-add-368d380 and RE-001-i3914-hash-signature-add-537b870).
* Variant 56 holds a payload struct (address, flag) instead of two fields. As two fields the arms come out in another
  order.
* Exactly one of the variants 55 and 61 also holds a payload struct. With neither, or with both, two pairs of arms are
  swapped (38 differing listing lines, same length). **Which of the two is the struct is not determined**: both choices
  give the same bytes. The harness uses 61.
* The u64 of that struct is compared by an exported function of another crate, so it is a call until ThinLTO inlines it.
  This is a **build device**. If it is inlined earlier, LLVM loads both fields first and folds the other operand, and the
  arm does not merge (10,329 bytes). What delays the inlining in the node's build is unknown.

## Inferences

* Names are ours. That the node has such payload structs follows only from the order of the arms.

## Limits

Unwind data is not compared. The older packet stays as the record of the negative results.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-global-vote-add-5378220/check.py
python3 -B research/work-items/RE-001-i3914-global-vote-add-5378220/check.py --rebuild work/gva-replay
python3 -B -m unittest research/work-items/RE-001-i3914-global-vote-add-5378220/test_packet.py
```
