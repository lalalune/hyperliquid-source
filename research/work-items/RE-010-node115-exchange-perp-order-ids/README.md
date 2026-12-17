# RE-010 · ID allocation on perpetual order insertion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which prepared limit orders consume an ID, and which sizes and identifiers
survive the [risk decision](../RE-010-node115-exchange-perp-caps/)?

## Two allocation sites

* With an absent preset ID, 0x23ecae0 through 0x23ecb05 reads the old
  word at exchange +0x38 and increments with unsigned saturation. At
  0x23ecd75 the pending order at rsp+0xb80 contains the optional priority
  pair at +0x48, price at +0x50, old ID at +0x58, user at +0x60, side at
  +0x74 and optional client ID at +0x75. The live quantity at rsp+0x1d8
  includes any reduction clamp. Its +0x28 byte permits resting for ALO
  and GTC. For 0x5902d3b and 0x590aa9b the bases are +0xa80 and +0x148.
* On rejection the caller performs its own saturating increment at
  0x23eaa98 through 0x23eaaad. 0x23eace8 forwards the old ID for display.
  0x23ead6c calls 0x23dafd0. In the other layouts 0x58fd232 and 0x5900b32
  call 0x58ea8d0. The two 27-byte maps at 0x5ee480 and 0x93869a agree.
  The low reason index selects the event status. For instance, IOC
  without a cross gives 23 and cap failures 14 through 17 all give 29.

The rejecting caller copies two 0x2b8-byte records with tag 3 at
0x23eae9a and 0x23eaee6. The second starts its payload with bit 63
plus 2. In the first, +8, +0x20 and +0x50 carry the symbol, N/A and
description. Only time-in-force 3 gives Market. 4 still gives Limit.
+0x68 is the displayed limit, +0x70 and +0x90 both use the input size,
+0x78 is the allocated ID and +0x80 is Unix milliseconds. The side,
unspecified-size flag, reduce-only flag, client ID and time-in-force
start at +0x98, +0x9a, +0x9b, +0x9c and +0xad. Packed time, user and
status are at +0xe8, +0xf4 and +0x129. This holds for the tested empty
child list, absent builder and ordinary limit branch.

## Implementation and replay

`src/exchange/src/perp_order_ids.rs` returns the pending book request
or a rejection with the first record's order fields. Supply
`Exchange.next_order_id` from input state. Zero in `orchestrator.rs` is
a default for constructing fixtures. Missing model inputs propagate
before mutation. `perp_pretrade.rs` hands the allocated order to the
placement continuation and forwards errors through account restoration.
Use the lower allocation entry for rejection details. The placement
wrapper discards the event. The tests in `src/exchange/tests/trading.rs`
also check batch consumption and maximum ID reuse.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-order-ids/verify.py`
with Rust 1.95.0 and cached dependencies. The static interpreter starts
at all three ordinary operations from the
[pretrade packet](../RE-010-node115-exchange-perp-pretrade/). It follows
the actual cap decision, stops before iterator construction on acceptance,
and follows rejection through formatting, copies and operation return.
Synthetic inputs supply valid metadata, preallocated event capacity and
the ABC symbol. Allocation, memcpy, deallocation and the empty drop path
are modeled. For main, the +0x378 sentinel enables the account gate.

Each layout gives 283 pending orders and 1,407 rejections spanning 17
reasons. All 5,070 outputs agree with Rust including binary64 bits.
The 18 single-byte controls change the two increments, both saturation
branches, time-in-force inversion and ALO reason in every layout.
`records.json` binds edges, FDE hashes, fixtures, outputs and controls.
Raw comparisons regenerate under `work/exchange115/perp-order-ids/`.

Open work includes iterator and match effects, full event transport
and consumption at 0x2419810, successful placement replies, preset IDs,
builder and child payloads, and panic and allocation failure paths.
This evidence covers one part of RE-010. No milestone changes.
