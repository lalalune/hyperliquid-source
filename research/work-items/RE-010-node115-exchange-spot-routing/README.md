# RE-010 · Spot placement routing and borrow failure

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which spot orders go through ordinary account preparation, and which
failures change future orders? This packet joins
[shortfall cancellation](../RE-010-node115-exchange-spot-preprocess/),
[borrow planning](../RE-010-node115-exchange-spot-borrow/) and
[ordinary preparation](../RE-010-node115-exchange-placement-accounts/).

## Observed on the three placement paths

- 0x22e7b0d invokes the shortfall helper before inspecting the
  first extra word. The signed branch at 0x22e7b17 skips planning
  for a negative word. For well-formed vectors the absent case is
  signed minimum and the ordinary empty vector has zero capacity.
  0x5af0c1d and 0x5af079d start the same sequence.
- On a negative word or a planning failure (tag three), the ordinary
  flag is zero. Tag two supplies its own byte. 0x22e7c63 calls
  0x2c3b470 with the user, consumed token, descriptor two and
  original row plus extras. Its reply starts at output +16.
  In an initial probe a stub wrote at +0 and the wrapper returned
  zeros. Moving the stub to the observed source fixed the projection.
- Tag one copies the replacement order and original 96 extra bytes.
  0x22e7e42 calls 0x2c31c70 directly with base, quote, required
  and user at +0xa8, +0xb0, +0xb8 and +0xc0. The two other
  paths call 0x5573d40 and 0x55746e0.
- Only an adjusted reply of 0x1a3 reaches the reset. 0x2c74c77
  tests the word, 0x2c74c82 clears +0x7bc and the restriction
  lookup/insert at +0xb78 precedes diagnostic nine at 0x2c74dcb.
  Existing and all-zero keys work. 0x22e7eed..0x22e7ef7 returns
  0xf1 with cause 12. Both timed versions inline this sequence,
  with the second tree shifted by 0xb70. Ordinary 0x1a3 is preserved.
  Other adjusted replies include 0xf1 with the original cause.

## Reconstruction and checks

`src/exchange/src/spot_routing.rs` supplies the shortfall and planning
passes and both call boundaries. `place_spot_in_account` runs the ordinary
account wrapper for the corresponding branch. The generic entry in
`placement_accounts.rs` retains preprocessing for existing callers.
`trading.rs` exposes the BorrowLend status. The two-request test in
`src/exchange/tests/spot_orders.rs` checks that the adjusted branch
bypasses unconfigured account windows and that the same order reaches
those windows after the reset. The shared handler and admission carry
the two writes.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-routing/verify.py`.
The offline interpreter executes each wrapper, the plan logic and
restriction insertion on empty or singleton trees. It checks the
unchanged extra bytes and operation user. It supplies shortfall,
ordinary and adjusted operations, the position and risk inputs from
the planning packet, allocation, key comparison and diagnostics.
The initial c records entry to the shortfall stub, including for
the absent sentinel. The Rust driver labels that stage and the
balance-read stage. The projection retains risk call order, arithmetic
reports, path, lots, price, TIF, client option, live extra words, reply
word, 0xf1 cause, enabled and restriction state at return and at
diagnostic time. It excludes padding, ownership and other reply payloads.

Each layout matched 2,630 inputs. The 2,147 ordinary calls preserved
854 replies of 0x1a3. Of 483 adjusted calls, 188 triggered the reset.
All 34 changed instruction controls produced different projections.
`records.json` binds input, output, FDE and control records. Raw files
are in ignored `work/exchange115/spot-routing/`. These cases isolate
sized non-reduce limit asks and supplied market replies. The adjusted
settlement, risk producers, full market behavior and broader exchange
acceptance remain separate. No captured process ran. No gate changed.
