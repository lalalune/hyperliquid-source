# RE-001 #3914 · Order effect list: update 0x3d97650 and the drop glue of its entries 0x3d84b60

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: what does the loop behind the matched wrapper 0x44da740 do, and what are the entries it walks?

## Result

| FDE | Bytes | Raw equal | Outside fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x3d97650,0x3d9788c) `Vec::retain_mut` with the closure of the update | 572 | 552 | 552/552 (5 fields) | matched |
| [0x3d84b60,0x3d84f75) `drop_in_place` of an entry | 1,045 | 979 | 973/973 (18 fields) | matched, 8/8 jump table arms |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, default
LLVM options, no registry dependency. [check.py](check.py) compares the complete FDEs, resolves every field, requires one
name per place and one place per name, compares the jump table at 0x7bda00 arm by arm, and requires that changing one
unmasked byte fails. [test_packet.py](test_packet.py) repeats this on the committed bodies. [offline.log](offline.log) has
two builds with empty cargo homes.

**Callees are not credited.** The drops of an order (0x3d8fc80), of a question (0x3d94d60) and of a pair of legs
(0x3d84600) are registered elsewhere. Here the first two are equal outside their fields. The third and `dying_next`
(0x3904b80) have the right length but differ, so those two are stand-ins.

## Observations

* Arguments: the vector and three references (u64, bool, f64). 0x44da740, the only caller, takes them by value.
* Entries are 0x2c8 bytes with nine variants; the tag shares the first word with a dataful variant.
* Only variant 1 is looked at. It holds an enum of three: an order at +0x10, an order at +0x8, and one without an order.
* If the u64 at order+0x70 equals the first argument, then either the f64 is written to order+0x88 and the entry stays, or,
  when the bool argument is set and the entry's own flag (+0x110 or +0x129) is clear, the entry is dropped and removed.
* The glue gives the other variants: two vectors, a vector of 0x288-byte rows, three variants that are one such row, an enum
  with four strings or the question at 0x3d94d60, and a map from 20-byte keys to vectors of 8-byte items.

## Inferences

* An order id, a price and "keep" flag are the natural reading; all names are ours. Type identity is not shown.
* The enum with the question has a variant after it without drop glue: the glue treats every tag but 0 and 2 alike.

## What the match depends on

| Change | Effect |
| --- | --- |
| `_ => true` instead of naming the other variants, or `let else` for the order variant | 572 bytes, inner enum tested 0,1 instead of 2,1 |
| flag copied out of the entry instead of referenced | 570 bytes |
| no second user of the question's drop in the unit of `Vec` methods | 1,239 bytes, question inlined |
| no by-value iteration over the first question set | 1,116 bytes, question 105 instead of 213 |
| no variant after the question | 1,045 bytes, one switch in another order |

The second users are build devices for the codegen context, not claims about the node's source.

## Component

0x44da740 is registered under exchange and is the only caller, so 0x3d97650 is registered there. The glue is a dependency
instance (rust-core, foundation) like the other drops in its run. Neither counts for l1-shared.

## Limits

Unwind tables are not compared. Field order is fixed with repr(C); fields named `pad` are unread by these two functions.
What the loop's caller means by the update is open.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-order-effects/check.py
python3 -B research/work-items/RE-001-i3914-order-effects/check.py --rebuild work/oe
python3 -B -m unittest research/work-items/RE-001-i3914-order-effects/test_packet.py
```
