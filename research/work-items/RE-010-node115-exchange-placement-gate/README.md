# RE-010 · Single-order admission and placement counters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What happens between the [collector](../RE-010-node115-exchange-placement-results/)
and the per-order account operations? `src/exchange/src/placement_gate.rs`
implements that wrapper and joins the checked batch, margin, placement,
reply and [priority debit](../RE-010-node115-exchange-priority-debit/)
stages. `orchestrator.rs` stores both counters, `spot_orders.rs`
holds the pair keys and `trading.rs` carries the rejection payload.
The public entry points in the new module are exported by `lib.rs`.
Integration tests live in `tests/trading.rs` and `tests/spot_orders.rs`.

| Collector | Wrapper | Inner operation | Book prices |
| --- | --- | --- | --- |
| 0x2703230 | 0x2c6a640 | 0x2c3a010 | 0x22f6370 |
| 0x5862ea0 | 0x55f7090 | 0x5593810 | 0x50eaf10 |
| 0x5864200 | 0x55f7e00 | 0x5591630 | 0x50eaf10 |
| 0x2703da0 | 0x2c6b3b0 | 0x22e7ad0 | 0x22f6860 |
| 0x58655d0 | 0x55f9290 | 0x5af0be0 | 0x50eb1a0 |
| 0x5864c60 | 0x55f8b70 | 0x5af0760 | 0x50eb1a0 |

## Observations

* After reading the monotonic clock, all six paths saturating-increment
  the word at +0xb60. The second word at +0xb68 advances only on
  status 0x1a2. These fields move by +0xb70 in rows three and six.
  At 0x2c6a7b2 the PDI is the global perpetual asset divided by 10,000.
  The perpetual wrapper uses the inner result from +16, whereas the
  spot wrapper reads the status at the start.
* 0x2c6b51c examines +0x3fc8 (+0x4b38 in row six). A high-bit-only
  sentinel selects the [tree](../RE-006-node115-variant-cursor/)
  at 0x35bd800. The alternative search at 0x455be80 indexes a sorted
  ring with 40-byte rows. Both search the internal spot pair ID.
  A hit skips the metadata test. On a miss, pair +8 in the 32-byte
  universe row must be nonzero. Otherwise 0x2c6b81a returns tag 0x66
  with the pair at +8, skipping execution. See the display record for
  102 in `src/action-wire/src/error_display/messages.rs`. Only key
  membership is inferred here. Callers must supply the placement keys.
* The optional observer at +0x4278 receives the address and start time.
  Failure uses the result at vtable +0x30. On success +0x28 receives
  side, original price times size divided by one million for perps or
  one hundred million for spot, and a midpoint option. The wrapper
  reads prices after execution. It computes the floor midpoint in u64,
  divides by the order price in binary64 and subtracts one. A missing
  side clears the option. The inactive floating payload is excluded.

## Verification

Run `python3 -B research/work-items/RE-010-node115-exchange-placement-gate/verify.py`
from the root with Rust 1.95.0 and an offline cache. The digest-checked
interpreter follows the wrapper, both pair searches and book selection
and price reads. It supplies the inner operation's result, feature 50
off, a monotonic timestamp, placeholder destruction and observer hooks.
The Rust driver populates real books inside the execution callback.
It compares counter values at execution and return, callback counts,
statuses, live payloads and observer data including exact binary64 bits.
The replay also checks argument correspondence including clock forwarding.
Actual local time is excluded from the cross-language comparison.

The initial driver rejected spot fixture 262 when seeding a book with
an ask of 3330066902242768664. `MAX_ORDER_CAP` limits insertion to
1000000000000000. The failed run and input hashes are in `validation.txt`.
The regenerated corpus restricts the book levels to that cap and
retains larger original-order values in arithmetic probes. Each of
six paths matches on 912 fixtures, including 265 local rejections in
each spot path. All 42 single-byte controls changed output. Raw logs
regenerate under `work/exchange115/placement-gate/`. The integration
tests cover admission failure, per-order rejection, the order of margin
writes, a changing book and priority accounting.

The native comparison starts at the wrapper. Inner account operations,
matching, fees, TP/SL group execution, profiling, invalid metadata traps
and full batch equivalence remain open. This packet claims no source
byte identity, runtime execution or milestone.
