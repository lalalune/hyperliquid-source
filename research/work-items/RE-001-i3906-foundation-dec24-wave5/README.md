# RE-001 / #3906: foundation lower half, wave 5

Two functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
start a time-weighted order. Rebuilt from one crate, both have the size of the whole FDE and equal it in
all 1,969 bytes outside 22 operands.

| Node function | Bytes | Raw-equal | Market |
| --- | ---: | ---: | --- |
| `0x2d2d960` | 2,057 | 1,972 | perpetual |
| `0x2d2e170` | 2,057 | 1,971 | spot |

Owner: orderbook, first-party; the code around the map calls is specific to this tracker.

## What they do

The arguments are the tracker and one record by pointer: order terms (+0, 40 bytes), metadata reference
(+0x28), event list (+0x30), ID (+0x38), block time (+0x40), first due time (+0x4c), user (+0x58).

1. A 0x68-byte running order is built: terms, start in milliseconds (`max(0)`), nothing executed, slice
   counter 1, due time, user.
2. An event with tag 4 is pushed: display record of the running order, a status without payload, ID, time,
   user. An event has 0x2b8 bytes in the perpetual and 0x2c8 bytes in the spot market.
3. (due time, user, ID) goes into the minimum queue.
4. The running order is inserted into the user's own map, which is created when absent. An old order with
   the same ID is overwritten without a trace.

## What the source shape shows

- The running order declares its fields as user, terms, start, due, executed size, executed value, counter.
  rustc writes a literal in declaration order, and other orders give other code. Layout is unaffected.
- The conversion to milliseconds is a function of its own that takes the time by value.
- The display function must share a codegen unit with its callers. Otherwise LLVM does not know that it
  keeps no reference, and the ring insert reads the second copy of the order instead of the first.
- `insert` has to be used once per map while `entry`, `or_default` and the ring search have other users. In
  the node those are `0x2d2fa80`, `0x2d30830`, the sweeps and the removals. `fill`, `advance`, `take`,
  `count` and `sweep` stand for them here and are not claimed.

`entry.rs` is that of `RE-001-node115-foundation-l1map-insert-inlined` with `or_default` added at the end.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has
  no registry entry. Nothing is executed or linked.
- 16 of 22 operands per body are proven: imports, compiled callees equal to the node's destinations outside
  their own operands, the panic text, and the panic location `base/src/l1_map/entry.rs:64:17`.
- 6 are not. The display function (`+357`) and the event's drop glue (`+1972`) are stand-ins. `or_default`
  (`+587`), the tree-to-ring `dying_next` (`+1031`, `+1591`) and the ring-to-tree `from_iter` (`+1189`)
  compile to other bodies here. `records.json` names each one.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

Names are inferred. The codegen-unit count is a build device. No component gate changes.
`offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
