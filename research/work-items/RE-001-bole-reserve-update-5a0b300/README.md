# RE-001 #3914 · BOLE reserve update with and without cap checks: 0x5a0b300 and 0x5a0b6e0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Question: which source shape gives the three reserve
updates that [the earlier comparison](../RE-001-node115-l1-bole-update/) missed
by 1 and 7 bytes, and the open sibling 0x5a0b6e0 below 0x5491190?

## Result

| FDE | Bytes | Raw equal | Relocated | Outside fields | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| [0x5a0b300,0x5a0b6de) | 990 | 957 | 44 | 946/946 | matched |
| [0x5a0b6e0,0x5a0b987) | 679 | 652 | 36 | 643/643 | matched |
| [0x2bbf970,0x2bbfd4c) | 988 | - | - | 14 differ | **not credited** |

[harness](harness/) is independent Rust, rustc 1.95.0, opt-level 3, overflow
checks, ThinLTO, no external crates. [check.py](check.py) compares complete
FDEs, decodes all 20 relocated fields in the target and requires each one to
lead to the same thing as in the build: `__udivti3` through 0x64dfaf8 to
0x63efec0, `memcpy` through 0x64df508, the quantity report through 0x64e4ea8 to
0x4524e40, and a Location equal to l1/src/qtys/mod.rs:835:1. The body of the
report function is a stand-in and is not compared. Changing one unmasked byte
must fail. [offline.log](offline.log) has two builds with identical bodies.

## Observations

* Both take (result, pool by pointer, side flag, direction flag, record pointer,
  &mut u64, &mut u64 on the stack) and copy 176 bytes into the result on success.
  The first result word 2 marks failure with a one-byte code at +8.
* 0x5a0b6e0 never reads its fifth argument. 0x5a0b300 reads only its byte +10.
* The side flag picks 32-byte records at +64 or +96. The index is their last word.
* Conversion is value * 10^14 / index, rounded up when the two flags differ.
  With the direction flag set and the result at least the held value, the held
  value is used and the amount is recomputed as held * index / 10^14.
* 0x5a0b6e0 returns the arithmetic code itself: 2 zero input with nonzero
  output, 3 quotient above u64, 5 subtraction underflow, 6 zero index.
  0x5a0b300 maps all of those to 12, a cap failure to 3 and the +24 word
  running short to 2.
* The cap checks load both limits before the first multiplication, compare the
  side total first and skip only the second comparison when byte +10 is set.

## Inferences

* The +24 word is cash, the flags are borrow and reduce, the limits are a pool
  cap and a user cap. These names follow the earlier BOLE packets.
* What the earlier probe missed: the +24 update sits in its own helper without
  an inline attribute, which keeps the address of the word live in both arms,
  and the limits are read before the conversion.
* 0x2bbf970 is the capped source again as a private function: it does not return
  the result pointer, and LLVM argument promotion passes byte +10 by value. The
  build has the right length and every instruction, but swaps the spill slots
  RSP+0x10 and RSP+0x18 (14 bytes). About 3,000 variants of the arithmetic,
  the helpers and the callers left that swap unchanged, so no credit is taken.

## Unknowns

Source names, real field types, the rest of the 176-byte record, the meaning of
the unread argument, the callers, and unwind data, which is not compared.
Field order is fixed with repr(C) in the probe; the original may differ.

## Replay

From the repository root, with fresh directories. Static comparison only; no
built program or node is run. Needs Python 3.12 and pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-bole-reserve-update-5a0b300/check.py
python3 -B research/work-items/RE-001-bole-reserve-update-5a0b300/check.py --rebuild work/bole-reserve
```
