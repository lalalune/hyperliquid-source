# RE-024 i3924: order-batch weight 0x41d5c40 (1 window, 100 B, first-party)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **action-dispatch**. Static analysis only; the node binary was never run.

## Result

`crate/` (MIT, rustc 1.95.0, thin LTO, 16 codegen units, no dependencies) rebuilds `0x41d5c40..0x41d5ca4` (100 B) byte for
byte: the function has no relocation fields, and every byte equals the node FDE body (`offline.log`, `records.json`).

## Observations (node bytes)

- Only reference: GOT slot `0x64e8e18`, called at `0x36c30bb` inside the action weight switch (jump table `0x79ae40`) with
  `rsi = payload + 8`. Its neighbours in that switch store `Ok(4.0)` / `Ok(0.0)` directly with the same tag `0x1a2`.
- Arguments: `rdi` = 16-byte result slot, `rsi` = batch (`Vec` ptr at `+0x8`, len at `+0x10`, byte flag at `+0x18`),
  `rdx` = configuration with an f64 at `+0x28`.
- len >= 10,001 (`cmp 0x2711; jb`): result tag `0x158` with the batch pointer in the payload word.
- Flag byte `+0x18` non-zero: `Ok(config f64)` (tag `0x1a2`).
- Otherwise a loop over 80-byte rows: if every row has byte `+0x21 == 2` and byte `+0x18 == 0`, `Ok(0.0)`, else the config f64.
- The same length test (`cmp 0x2711; jb`, error tag `0x158`) appears in the neighbour `0x41d5cb0` (registered batch reduction
  flag, RE-010-node115-dispatch-switches), which supports the attribution to action-dispatch.

## Inferences and build devices

- Names are inferences: `Batch.orders`, `grouped`, `Order.reduce_only` (u8), `Order.tif` with `Alo = 2`, `Config.weight`, and the
  error variant `TooManyOrders`. Offsets, compared values and tags are observed. The error enum is a `repr(u16)` stand-in whose
  only role is to give tags 0..=417 so that `Ok` takes the niche 418 (`0x1a2`).
- The row flag is a `u8`: a `bool` or two-valued enum compiles to `test byte,1` instead of the node's `cmp byte,0`.
- Source shape found by trial; the other forms tried during development are not part of this evidence and are described only: the length test written as
  `len().min(10_001) == 10_001` (as in the neighbour packet), the grouped flag returned before the loop, and the loop result
  kept as a value (`let free = ...all(..); if free {0.0} else {weight}`). `any`, `find`, `for`-loop and combined `||` forms
  thread the loop exit into separate stores and differ.
- The function is reached through a function pointer in `main` so that it stays out of line.

Reproduce: `python3 research/work-items/RE-024-i3924-order-batch-weight/verify.py --build`.
