# RE-010 #3915: node #115 whole spot placement 0x58fe4d0 with nonzero spot fee rates

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Part of #3915 and #3919. This changes no acceptance gate.

[RE-010-node115-spot-whole-call](../RE-010-node115-spot-whole-call/) ran the
spot placement `0x58fe4d0` (engine `0x5905cf0`) whole, but its fee tracker
had zero spot rates, so every charge was 0. `fees.py` reruns 12 of its
sequences with four fee settings and prints the same lines (reply, fills,
book, open-order counts, every spot balance).

## Method

The world is unchanged except for two fee words and, for two settings, one
quote-table row:

* Fee tracker (exchange `+0x7d8`, the world's `F`): spot taker (cross) rate
  at `F+0x78`, maker (add) rate at `F+0x80`, the offsets that
  [RE-010-node115-exchange-spot-fees](../RE-010-node115-exchange-spot-fees/)
  gives for `0x3c16680`. The perpetual pair at `F+0x68` stays 0.00045/0.00015.
* `reduced`: the base token 1 is added to the quote table at exchange
  `+0x378`. `0x3d4e450` reads it through `rdi = exchange+0x90` at
  `rdi+0x2e8`: word 0 equal to `1<<63` selects a B-tree, otherwise a sorted
  ring (capacity, pointer, head, length of 16-byte rows token, halted).

Settings (taker, maker, reduced): ordinary (0.0007, 0.0004), rebate
(0.0007, -0.0002), reduced (0.0007, 0.0004, yes), reduced_rebate (0.001,
-0.0003, yes). The Rust side sets `AccountState.sub_accounts.default_rates`
to `[0.00045, 0.00015, taker, maker]` and, for `reduced`, adds `Token(1)`
to `spot_orders.quote_halted`. The header of each vector block carries the
rate bits (`rates=taker,maker,reduced`).

## Observations

* The fee is charged on the token each side receives: in
  `maker_partial+ordinary` the taker ask B receives 1,000,000,000 quote and
  pays 700,000; the maker bid A receives 20,000,000,000 base and pays
  8,000,000. With a negative maker rate the maker receives a 200,000 quote
  rebate instead.
* With token 1 in the quote table, the first crossing order is rejected
  with reason 19 and still consumes an order ID (book next ID 101 to 103);
  resting orders are accepted. The reduced (divide by five) fee arm is
  therefore not reached by these sequences.

## Result

48 sequences, 1,306 lines; 38 sequences differ from the zero-rate run (the
other 10 print the same lines as at zero rates). `Exchange::place_spot_limit`
prints the same lines for every operation
(`place_spot_limit_charges_the_target_fees` in
`src/exchange/tests/spot_call_115.rs`), 26 of them `reply reason 19`.

Controls: `edited_fee_vectors_are_detected` changes the taker fee, the
maker fee and the reason-19 reply in the committed vectors and requires
each to fail. `tests/test_spot_whole_call_fees_115.py` reruns 4 sequences
and shows that without the two fee words the vectors change.

## Limits

* Only the default rates (no per-user override, trial, referral, builder
  or stake rows), one pair, network mode 0. The class-1 (reduced) and
  class-2 (outcome) fee arms are not reached; RE-010-node115-exchange-spot-fees
  covers them at the quote level.
* Where the fee and rebate go (fee recipient or collected totals) is not
  printed: only the users' balance rows are compared.
* Why reason 19 is raised for a base token in the quote table is not
  traced here; only the reply, ID use and state agree.

## Reproduce

```sh
python3 -B research/work-items/RE-010-node115-spot-whole-call-fees/fees.py --check
python3 -m unittest tests.test_spot_whole_call_fees_115
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test spot_call_115
```
