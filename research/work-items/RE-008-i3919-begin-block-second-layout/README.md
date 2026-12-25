# RE-008 #3919 node #115: begin_block does the same for both state layouts

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the target was executed:
`tools/x86_115.py` interprets its instructions. Issue #3919 (`exchange`). Status: observed in the runs. The findings
marked "read" come from the disassembly only.

## Question

The packets about whole runs of `begin_block` use `0x54a9c70` and leave its copy `0x54b66b0` open. Is it another
behavior, or the same source compiled for another type?

## Findings

1. The two states differ in one field. The first has 0xb70 bytes at +0x7c0. The second has none there, and every field
   behind it is 0xb70 lower: the list of DEXes is at +0x1338 and +0x7c8, the chain at +0x170a and +0xb9a, the signers at
   +0x4a78 and +0x3f08.
2. The 18 markets of
   [`RE-008-i3919-begin-block-active-run`](../RE-008-i3919-begin-block-active-run/README.md) were given to both functions,
   to the second in its own layout. The published records, the final orders, accounts, open interest and premium samples
   are the same, and so is the order of the timed steps.
3. Read: the calls are the same in the same order, apart from copies of the called functions, for example the publisher
   `0x593b2f0` and `0x593a7a0`, the price update `0x54cfa90` and `0x54d57b0`, and the due cancels `0x54dd4f0` and
   `0x54dcfe0`. Only the first one calls `0x5b298d0`, which records the duration of a step, `0x51fc8f0`, `0x51fbf70`,
   `0x51fb310` and `0x51fc750`. The field at +0x7c0 has the data of that recorder (+0x12d8 is in it).

So the vectors of the first layout, which `exchange` and `hl-node` repeat, hold for the second as well.

## Controls

A changed byte in the second function (its call of the publisher) is detected (`offline.log`).

## Limits

- What the 18 markets do not have is not compared: liquidations, a new day, auctions, dust, HIP-3 DEXes, due TWAPs.
- There is a third copy, `0x2bdf8f0`, in the second layout. It starts the thread pool in a way that this test world does not
  replace, so it is not run.
- The state before the block is written by the functions of the first layout and then moved.
- No code changes, no gate changes and no byte window.

## Reproduce

```
python3 -B research/work-items/RE-008-i3919-begin-block-second-layout/verify.py
```
