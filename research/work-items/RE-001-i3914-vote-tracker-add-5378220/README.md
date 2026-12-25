# RE-001 #3914 · Tracker add for VoteGlobalAction, 0x5378220 (partial, no byte credit)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Function [0x5378220,0x537aa59), 10,297 B, component l1-shared (owner evidence: RE-010-node115-vote-tracker-add-5378220).
Question: does the generic source that gives the four matched sibling instances also give this one?

## Result

**Not matched.** The build is 10,452 B, 155 B too long. The registry row is unchanged and still has no credit.

What is new is structure, not a closer overall score. Same metric as the first packet's verify.py, both bodies:

| | First packet | This harness |
| --- | ---: | ---: |
| Length (target 10,297) | 10,305 | 10,452 |
| Instructions (target 2,080) | 2,084 | 2,106 |
| Ratio, registers kept | 0.7248 | 0.8457 |
| Ratio, mnemonics only | 0.8967 | 0.8763 (lower) |
| Ratio, registers masked | 0.8650 | 0.8624 (lower) |
| Matched siblings given by the same source | not tested | 4 of 4 |

The stack frame (0x878) and the sequence of constant copy lengths are equal to the target (records.json, `shape`). So are the
slots of the signer setup: the shared temporary rsp+0x2b0 and the item split at byte 20 (rsp+0x150 and rsp+0x140), which the
first packet could not produce.

## Observed in #115

* The function returns the whole agreed struct. The result pointer is saved to rsp+0x1a8 at entry, and 0x537a97b copies
  0x130 bytes there: 240 (VoteGlobalAction) + 2 x 32 (vote maps). The first packet returned only the digest; that was wrong.
* The digest is moved into the result once (0xf0 bytes at 0x5378b90), not cloned again.

## Why this form, and not a higher ratio

offline.log lists ten builds (`check.py --variants`). Two score higher on both masked ratios and are rejected:

* returning only the digest (0.9008 mnemonics, 0.8882 registers masked) contradicts the 0x130-byte result;
* the known-signer test by reference (0.9146, 0.9069; 10,255 B) gives frame 0x838 and none of the four siblings.

So these ratios do not rank source forms here. This form was picked, out of more than 160 scored builds and some that were not
logged, for the siblings, the frame and the copies. After that many tries, agreement on those points is weaker evidence
than a prediction would be. A match would still need the exact bytes.

## Source facts

* `D: Clone` is enough for all four siblings 0x368acd0, 0x368d380, 0x368e2e0 and 0x537b870; the earlier harness asked for
  `D: Copy`, which VoteGlobalAction cannot meet. Each build checks them with relocations resolved to fields; they were
  matched and are credited by other packets.
* That all five are instances of one generic source is inferred from the shared source location and these matches.

## What still differs

* Block order: the target falls through into the loop header at 0x5378360 and has the block that drops the digest at
  0x5379d60. The build puts that block above the header and jumps into the loop. The inlined comparison blocks of
  VoteGlobalAction then come in another order.
* Low spill slots: the digest is at rsp+8 in the target and at rsp+0x10 in the build. The signer tag is spilled to another slot.

No tried source form changes the block order. The cause is unknown.

## Harness properties, not claims about the node

`codegen-units = 6` is set only for this small harness. The default gives 10,435 B with ratio 0.8268 (registers kept);
one unit leaves no comparable body. Edition 2024 gives the same scores as 2021. The set lookup, quorum and map functions
are stand-ins. No registry dependency; rustc 1.95.0, opt-level 3, overflow checks, ThinLTO.

## Replay

From the repository root, with fresh directories. Static comparison only; no built program or node is run. Needs capstone
and pyelftools.

```sh
python3 -B research/work-items/RE-001-i3914-vote-tracker-add-5378220/check.py
python3 -B research/work-items/RE-001-i3914-vote-tracker-add-5378220/check.py --rebuild work/vta-replay
python3 -B research/work-items/RE-001-i3914-vote-tracker-add-5378220/check.py --variants work/vta-variants
python3 -B -m unittest research/work-items/RE-001-i3914-vote-tracker-add-5378220/test_packet.py
```
