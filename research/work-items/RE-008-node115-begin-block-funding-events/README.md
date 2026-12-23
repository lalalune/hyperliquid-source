# RE-008 #3919: node #115 0x51fc8f0, the funding event after each settlement

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The node was not run; `events.py`
interprets its code in `tools/x86_115.py` (the World of
[RE-006-node115-whole-match-call](../RE-006-node115-whole-match-call/)).

## Question

`begin_block` 0x54a9c70 calls `0x51fc8f0(exchange+0x7c0, time, records,
clearinghouse)` at `0x54aa26d`, right after each dex's settlement
`0x44770f0` (see
[RE-008-node115-begin-block-distribute-funding](../RE-008-node115-begin-block-distribute-funding/)).
The records are the settlement's 72-byte payment records. What does it do
with them, and does Rust agree?

## Setup

`events.py` calls `0x51fc8f0` directly with:

* a zeroed 0xb70-byte state X: `X+0x9f0` (exchange `+0x11b0`) set to `1<<63`,
  so the optional consumer `0x50fde50` is absent; `X+0x798` (exchange
  `+0xf58`) set to 0 (sink present) or `1<<63` (absent); byte `X+0xb68` and
  24 bytes at `X+0xb50` set to marker values;
* a clearinghouse with the universe at `+0x08/+0x10` (32-byte rows: name
  capacity, pointer, length, sz_decimals byte at `+0x1d`) and the dex at
  `+0x50`;
* a record vector (capacity, pointer, length) of 72-byte records: asset
  `+0`, payment `+8`, size `+0x10`, rate bits `+0x18`, notional `+0x20`,
  user `+0x28` (20 bytes), time `+0x3c` (12 bytes; layout of
  [RE-010-node115-exchange-funding](../RE-010-node115-exchange-funding/)).

Stubbed: the clock `0x1629690` (GOT `0x64e0990`) writes 12 fixed bytes; the
event recorder `0x51ca4e0` is cut at its entry and its arguments are
recorded (its delivery is modelled in `src/node115-event-context-id`). The
bounds panic block `0x59610b1` stops the run and is reported as `panic`.

## Observations

* Without a sink (`X+0x798 == 1<<63`, `0x51fc977`) the record vector is
  freed and nothing is sent.
* With a sink, the clock is read once, the records are converted in place
  by `0x5960e20`, and one 0xf8-byte record goes to `0x51ca4e0`: variant
  word `(1<<63)+5`, the converted vector, 32 zero bytes at `+0xc8` and the
  time argument at `+0xe8`; the byte `X+0xb68`, the clock value and the 24
  bytes at `X+0xb50` are the other arguments. All 34 sends had exactly this
  shape.
* Each converted row (72 bytes): the asset's universe name as a new String
  (empty if the asset's dex, `asset / 10000`, is not `+0x50`, if
  `asset % 10000` is past the universe, or if the name is empty), payment
  as f64 divided by 1e6 (constant at `0x4599a0`), signed size as f64 divided
  by `10^sz_decimals` (table at `0x91ea50`, indexed by the raw byte; 0.0
  without a lookup when the size is 0), the rate unchanged, and the user.
  The notional and the record time are dropped.
* A nonzero size whose asset is not in the universe reaches the bounds
  panic `0x59610b1` (`l1/src/perp_meta.rs:163`).

## Result

50 cases (10 named, 40 from seed `0x51fc8f0`): 34 sends with 76 rows, 6
without a sink, 10 panics (`events.log`). `exchange::funding_events`
(`src/exchange/src/funding_events.rs`, new) gives the same result for all
50 in `src/exchange/tests/funding_events_115.rs`: the same rows bit for
bit, `None` without a sink, and `MetaIndexPanic` for every panic. Each of
four edits to the vectors (a payment, a size, the sink flag, a panic case
given size 0) makes exactly one case fail. Jump controls (`events.log`):
inverting `0x51fc977` (sink) changes 10/10 named cases, `0x5960f65` (dex)
2/10, `0x5960fa1` (empty name) 2/10, `0x5961035` (size 0) 5/10.
`tests/test_begin_block_funding_events_115.py` checks the manifest and log,
reruns every fifth case and the `0x51fc977` control.

## Limits

* The optional consumer at exchange `+0x11b0` (`0x50fde50`, 2,887 bytes,
  `base/l1_map/entry.rs`) is never present here; what it keeps is unknown.
* `0x51ca4e0` is not run here; the time, hash and header fields are
  observed but not compared with Rust, which has no event sink in
  `exchange`.
* The records are synthetic, not produced by a real settlement run, and
  `funding_event` is not yet called from `begin_block_and_settle`.
* Names in the universe are plain bytes; the String allocation path is
  only exercised for names up to 4 bytes.

## Reproduce

```sh
python3 -B research/work-items/RE-008-node115-begin-block-funding-events/events.py --check --controls
python3 -m unittest tests.test_begin_block_funding_events_115
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test funding_events_115
```
