# RE-001 #3914 · End of a single-event vote: 0x5375fa0 and copy 0x28abef0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: what does the 1,433-byte body between the vote quorum and tracker `add` functions do?

## Result

| FDE | Bytes | Raw equal | Outside 17 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x5375fa0,0x5376539) | 1,433 | 1,370 | 1,365/1,365 | matched |
| [0x28abef0,0x28ac489) | 1,433 | 1,369 | 1,365/1,365 | matched, same compiled body |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, default codegen units and
LLVM options, no registry dependency. [check.py](check.py) compares the complete FDEs, resolves every field, requires one
name per place and one place per name within a copy, and that changing one unmasked byte fails.
[test_packet.py](test_packet.py) repeats this on the committed bodies. [offline.log](offline.log) has two builds with empty
cargo homes and equal output.

**No callee is credited.** Of the compiled callees only 0x1680cab equals the target outside fields. The others are
stand-ins, listed in windows.json: the claim comparison, claim drop and map removal have other bodies here.

## Observations

* Arguments: result slot and tracker. The key is a local that is passed by address (`lea rdx,[rsp+0x17]`) and never
  written.
* The map at tracker+0x18 gives up its record through 0x4dde7e0. A first word of 0x87 means there was none: the result
  is None.
* The 272-byte record is a 240-byte claim and an `L1Map` at +0xf0 from such claims to 64-byte rows. A first word of
  0x86 means no claim. Tree nodes hold claims from +0x2c0 in steps of 0xf0; deque rows are 0x130 bytes.
* With a claim that has a row, the 20-byte keys of the row's map at +0x20 are collected through 0x5348cf0. That set is
  the result, a tag word and 24 bytes.
* The record is then moved, and lookup and collection run again on the moved copy. This second set is dropped at once.

## Inferences

* Same source as the bridge function 0x53758a0 (RE-001-bridge-vote-finish-53758a0), with another key, claim and rule.
  The rule applied to the second set left no code here.
* The key has no bytes. A plain `()` local compiles to a dangling constant in some forms of the source, a unit struct
  gave a stack address in every form tried. Its real type is open.
* The tag is one 64-bit word with 134 values: only then is its niche larger than that of the map, so that None lands
  at 0x87. The names of the values are not claimed.
* Names are ours.

## What the match depends on

* `voters` must be inlined by cost, not by `#[inline(always)]`. Optimized alone first, it lets `collect` write into its
  own result slot, and the tag is stored after the call. Inlined early, the set is built in a temporary and copied.
* `L1Map::get` without a hint keeps `voters` under the limit before linking (285 against 250 with `get` inside).
* No other by-value iteration over `BTreeSet<Address>` in the harness: then `dying_next` has one caller and the set's
  drop is one 845-byte function, as in the target.

## Limits

Unwind data is not compared. Field order is fixed with repr(C). tracker+0..0x18, row+0..0x20 and the contents of the
claim are not read here.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-single-event-vote-finish/check.py
python3 -B research/work-items/RE-001-i3914-single-event-vote-finish/check.py --rebuild work/vf
python3 -B -m unittest research/work-items/RE-001-i3914-single-event-vote-finish/test_packet.py
```
