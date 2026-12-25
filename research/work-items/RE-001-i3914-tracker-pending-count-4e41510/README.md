# RE-001 #3914 · Signature tracker, open global votes of one signer: 0x4e41510

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends. Component l1-shared.
Question: is the function called by the global vote add (0x5378220) the same source as 0x4e40990
(RE-001-i3914-tracker-pending-count-4e40990) with the vote action as the voted value?

## Result

| FDE | Bytes | Raw equal | Relocation fields | Jump table cells | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| [0x4e41510,0x4e44bf6) | 14,054 | 13,710 | 88 (352 B), all resolved | 205/205 equal | matched outside the fields |

Yes. [harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 7 codegen units, no
registry dependency, no LLVM option. The count is the source of 0x4e40990 unchanged; the vote action types are those of
RE-001-i3914-global-vote-add-5378220. [check.py](check.py) compares the compiled function with the complete FDE, resolves
every field, requires one name per place and one place per name, compares each jump table cell with the target's, and
requires that changing one unmasked byte fails. [test_packet.py](test_packet.py) repeats the checks on the committed
bodies. [offline.log](offline.log) has two builds with empty cargo homes and equal output.

**No callee is credited.** `callees` in windows.json compares each compiled callee and constant with the #115 item its field
leads to. The map searches, panics and constants are equal; the comparisons of the maps inside a vote action and one
outcome comparison are stand-ins and DIFFER.

## Observations

* Same walk as 0x4e40990: votes for values other than the agreed one whose signer map holds the signer, added up over all
  records, saturating.
* Records are 272 bytes; the compiled map key is zero-sized in this harness, as in the matched add.
* The derived comparison of the vote action is inlined, with 4 jump tables.
* Its only direct caller is 0x53788f9, inside the global vote add.

## What the match depends on

* All points in the README of RE-001-i3914-tracker-pending-count-4e40990, among them the **codegen unit split**: the
  tree `Iter::next` and `LazyLeafRange::init_front` in one unit, the lookups and the sum in others. With `init_front` in
  its own unit the function is 13,974 bytes and only the three tree descents differ.
* The two `pad` functions of the harness are **build devices**. They only keep two units large enough not to be merged
  and have no counterpart in the node.

## Inferences

* Names are ours. How the node's build split the units is unknown; only the grouping above follows from the bytes.
* Which of the vote variants 55 and 61 holds a payload struct stays open, as in the add.

## Limits

Unwind data is not compared.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-tracker-pending-count-4e41510/check.py
python3 -B research/work-items/RE-001-i3914-tracker-pending-count-4e41510/check.py --rebuild work/pending-vote-replay
python3 -B -m unittest research/work-items/RE-001-i3914-tracker-pending-count-4e41510/test_packet.py
```
