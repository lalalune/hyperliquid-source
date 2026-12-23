# RE-010 #3915: the event vector of node #115's whole spot placement 0x58fe4d0

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Part of #3915. This changes no acceptance gate.

[RE-010-node115-spot-whole-call](../RE-010-node115-spot-whole-call/) compared
the reply, fills, book and balances of `0x58fe4d0` (engine `0x5905cf0`). The
seventh argument is an event vector that the target appends 712-byte
records to; that packet did not read it. `events.py` reruns the same 35
sequences and prints each record after the state lines.

## Record decoding (observed on these runs)

| tag | printed | fields |
| --- | --- | --- |
| 2 | 80 bytes from the record start | level change; Rust `Record.prefix` (bytes it leaves `None` are not compared) |
| 3, word +8 below `1<<63` | `code time user description` | code byte `+0x129`, time `+0xe8` (12 bytes), user `+0xf4`, description at `+8` (layout of RE-010-node115-exchange-spot-description) |
| 3, word +8 equal `1<<63` | `code time user description` | code byte `+0x110`, time `+0xf0`, user `+0xfc`, description at `+0x10` |
| 3, word +8 equal `(1<<63)+2` | `end` | none |
| 6 | `oid oid f0 f1` | oids of the two sides of the copied fill at `+8` (`+0xf8` of each 0x128-byte side), bytes `+0x2b1`, `+0x2b2` |
| 8 | `oid oid price side` | as 6, word `+0x290`, byte `+0x29a` |
| 10 | `asset n [user k oid...]` | asset `+0x28`; ring at `+8` (capacity, pointer, head, length) of 48-byte groups: user (20 bytes), id vector pointer `+0x20`, length `+0x28` |

Counts (`events.log`): tag 2 180, tag 3 225 plus 167 `end`, tag 6 39,
tag 8 78, tag 10 129. Status layouts and codes: word below `1<<63` with
codes 0 (129), 18 (8), 22 (4), 23 (24), 30 (2); word `1<<63` with codes
1 (49) and 9 (9).

Static support for the second layout (capstone, `0x5905cf0`): the engine
copies the 0xa8-byte description to record `+0x10` (`0x5908887`), stores
`1<<63` at `+8` (`0x5908909`), the byte 1 at `+0x110` (`0x5908919`) and tag
3 (`0x5908921`), then appends the 712 bytes (`0x5908958`). The site that
writes code 9 was not located.

Not decoded: in the second layout the two addresses at `+0xc0`/`+0xd4` and
the words from `+0x128` (in `maker_partial` the maker, the taker and the
two balances before the fill); the byte `+0x108` of the first layout; the
payload fields of tags 6 and 8 other than the two oids (the fill line
already prints the fill). The layout word itself is not compared.

## Negative result: status code 1 is not the second layout

The first version printed the `1<<63` layout as `closed` and assumed that
Rust's `SpotStatus` code 1 is exactly that layout. On main `3513cdb4ce`
this failed for 7 of 168 operations (`self_trade`, `random_8` twice,
`random_13` twice, `random_15`, `random_19`): 9 records in that layout are
Rust code-9 statuses (removed resting orders), which Rust printed as the
other layout. Reading the record bytes then showed that this layout has its
own code byte at `+0x110` (1 or 9), so the code is now printed from the
layout-specific offset and the layout itself is left out of the
comparison.

## Rust side

`src/exchange/tests/spot_call_115.rs` prints `SpotPlacement.events` from
`Exchange::place_spot_limit` in the same format when the scenario line
carries `events`. A `.` in a Rust tag-2 line (a byte that
`node115_level_change_record` leaves `None`) matches any target byte.

## Result

On main `3513cdb4ce` plus this change, `place_spot_limit_appends_the_target_events`
passes: the events of all 168 operations in 35 scenarios match the target
(`rust.log`). `edited_event_vectors_are_detected` changes a status code
(9 to 1), the first byte of a tag-2 record and a tag-8 price, and each edit
makes exactly one operation fail.

What this proves: for these scenarios, the order, tags and decoded fields
listed above of the records the target appends to the event vector during
0x58fe4d0 equal those of `SpotPlacement.events`. What it does not prove:
the undecoded bytes listed above; which of the two status layouts the
target uses (Rust has a single `SpotStatus`); events outside these
scenarios (no trigger, TWAP or multi-asset cases).

## Reproduce

```sh
python3 -B research/work-items/RE-010-node115-spot-whole-call-events/events.py --check
python3 -m unittest tests.test_spot_whole_call_events_115
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test spot_call_115
```
