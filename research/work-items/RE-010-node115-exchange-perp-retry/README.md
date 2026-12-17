# RE-010 · Retry after a maker capacity failure

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which makers receive a second decision before the
[sweep](../RE-010-node115-exchange-perp-sweep/) consumes a result?
Files are `src/exchange/src/{perp_retry,perp_fill_priority,perp_fill_size,perp_sweep,perp_remainder,lib}.rs`,
`src/action-dispatch/src/account_preparation{.rs,/ledger.rs,/order.rs}`,
`src/exchange/tests/trading.rs` and exchange Cargo.toml and Cargo.lock.
The test uses the existing quantity source directly to initialize live DEX accounts.

## Observation

* 0x23ecf75 calls 0x23f5460. Any nonzero maker byte at result +0x2a0
  skips the retry. For zero, 0x23ecf9e calls 0x2b6e390 on the index
  at +0x968 with the resting order's address at +0xf8. A missing key
  returns zero. In the singleton path the function compares all 20
  bytes and returns row +8 on a match. Returned pointer +0x3c must
  contain 4 with exchange +0x7b8 clear or 3 with +0x7b9 clear.
* 0x23ecff5 resolves the DEX at +0x7c0 with the pending market's
  index. 0x23ed053 calls 0x2a88af0 for the maker with token at DEX
  +0x58, ecx one, DEX index, descriptor two and class-four flag.
  0x2a88b92 calls the same sweep as the
  [placement wrapper](../RE-010-node115-exchange-placement-accounts/).
  0x2a88bcf and 0x2a88bfa select the class-specific preparation.
  Rejected transfer legs still reach the second attempt.
* 0x23ed07b repeats the decision using the original asset, maker,
  state, incoming order and remaining quantity from stack +0x1d8.
  0x23ed08e drops the first result. 0x23ed0a6 copies all 680 bytes
  of the second before reading the new maker byte and joining the
  ordinary path at 0x23ed0b4. A second zero stops here too.

## Reconstruction and validation

The checked batch shares its admission and book with the maker path.
The low-level AccountState-only entry assumes unwrapped makers.
The initial decision has no settlement writes. Transfer changes from
the [live ledger](../RE-010-node115-account-ledgers/) feed the margin
snapshot before the next decision. The integration test moves ten
billion spot units for an initially unfunded maker, fills 200 lots,
then observes a rejected empty IOC and one group priority debit.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-retry/verify.py`.
The static replay compares 1,822 decisions, including 202 class-three
and 192 class-four retries. Fourteen independent byte changes affect
the observed outputs. The first Rust probe incorrectly expected
movement counters to stay constant. The first fixture observed six
instead of three. The corrected comparison checks the global and
keyed movement counts, keyed acceptance count, decision byte, attempt
count and ordered risk and leg calls. There is no new taker admission,
depth change or restoration around this maker. Raw projections are
under ignored `work/exchange115/perp-retry/`.

The interpreter supplies two distinct result payloads, checks argument
identity, observes the drop and checks replacement of every byte. The
Rust projection uses a changing remaining-lot field to distinguish
decisions with equal status. Risk, transfers, BLP absence, drops and
external storage have the same boundaries as the placement probes.
This does not establish populated hash-table lookup, matching internals,
live transfer arithmetic, post-fill ledger synchronization or timed
variants. No node process ran and no acceptance gate changed.
