# RE-001 / #3906: foundation lower half, wave 6

Two functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
move a running TWAP on after a slice. Both rebuilt functions have the size of the whole FDE and equal it in
all 1,566 bytes outside 24 operands.

| Node function | Bytes | Raw-equal | Market |
| --- | ---: | ---: | --- |
| `0x2d30830` | 1,662 | 1,570 | perpetual |
| `0x2d30eb0` | 1,662 | 1,570 | spot |

Owner: orderbook, first-party. `RE-006-twap-advance-115` and `RE-006-node115-twap-advance-source` describe the
behaviour of a copy in another crate; this packet gives source that compiles to these two bodies.

## What they do

Arguments: tracker, user (by reference), ID, state, event list.

1. The user's order map is created when absent; without the order nothing else happens.
2. The due time moves by 30 seconds. If it is still before the block time (state +0x60), the gap in seconds
   is divided by 30, rounded up, multiplied by 30 and added once. An overflowing date becomes the latest
   representable time.
3. Due time and slice counter (saturating) are stored.
4. The order is finished with status 2 when the executed size has reached the total, or when the counter is
   above `2 * (seconds / 60) + 1`, with the minutes truncated. Otherwise (due time, user, ID) is queued.

## What the source shape shows

- Every floating-point step goes through `if x.is_finite() && x >= 0. { x } else { 0. }`. LLVM turns exactly
  this form into the node's tests for normal, positive subnormal and zero; 25 other forms gave other code.
- The comparison takes the block time by value and the due time by reference. With two references one load
  changes sides.
- The time is copied before the seconds are converted, so the conversion stands inside the call.
- As in wave 5, the functions need the other users of the maps in their crate.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has
  no registry entry. Nothing is executed or linked.
- 22 of 24 operands per body are proven. Compiled callees equal the node's destinations outside their own
  operands, among them the conversion of seconds `0x15ed960` and three chrono functions. The eleven constant operands
  equal the node's, and `ceil` goes to the registered library body.
- 2 are not: `or_default` (`+66`) compiles to 315 bytes, 332 in the node, and the finishing functions
  `0x2d32de0` and `0x2d32af0` (`+1446`) are stand-ins here. `RE-006-node115-twap-removal-event` matches those.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

`l1_map` is the source of wave 5, by path. Names are inferred. The codegen-unit count is a build device. No
component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
