# RE-010 #3924: `reserveRequestWeight` in hl-node blocks, as node #115 runs it

- Component ID: `action-dispatch` and the block runner of `hl-node` (`src/hl-node/src/block_actions.rs`), issue #3924.
  The reply is `userRateLimit` (#11361).
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Addresses are linked VAs.
- Source commit / reference commit: written on `33e378f808`, then merged with `7b14c9361d`, `a4ad5d854b`, `890fa24b30` and
  `d6aa309b71`. The results are from the merged sources.
- Claim status: observation for what `verify.py` interprets and for the anchors it checks. "Inferred" marks inferences, and
  "read" means read in the disassembly only.
- Scope included and excluded: router arm 66 (tag `0xc8`) from its wrapper to the last balance it changes, its weight, its
  signer class, the stored reserve and the reply. Excluded: the action delayer (`0x3becda0`) and starts from a #115 state
  file.

Nothing of the target was executed. `tools/x86_115.py` interprets its bytes.

## Question

hl-node refused every block with this action and reported a reserve of 0. What does #115 check, in which order, who pays,
who gets the fee, and what does it write?

## What was interpreted

`verify.py` builds one exchange with the main DEX, its accounts, positions, order margins, fee tracker, user rows and
restricted users, and runs a whole wrapper on it. The row lookup (with its hash and probe), the balance `0x446bdd0`, the
debit `0x447db40`, the fee post `0x4479590` and its credits `0x4477930` run on that same state. Only the allocator, the C
memory functions and the panic entries are hooks. The layout of the clearinghouse is the one of
[RE-007-node115-i3916-backstop-takeover](../RE-007-node115-i3916-backstop-takeover/README.md). Earlier packets ran these
parts apart, or with injected balances
([reserve-http](../RE-012-i11361-user-rate-limit-fields/reserve-http/README.md),
[charge](../RE-007-node115-dex-registry-charge/README.md)).

66 cases ran in five compiled copies, which agree on every result:

| Entry | Called for (read) | Charge |
| --- | --- | --- |
| `0x2c0b5a0` | arm 66 of the central router, `0x609f00[66]` -> `0x2bda949` | `0x2c69b70` |
| `0x550f600` | timed wrapper | `0x55f5cc0` |
| `0x5540b70` | recording wrapper, fields 0xb70 higher | `0x55f5af0` |
| `0x58c2300` | router `0x55f99b0`, which runs the inner action of a `multiSig` | `0x55f5cc0` |
| `0x58c23a0` | router `0x55faa80`, fields 0xb70 higher | `0x55f5af0` |

The last two check no restriction, so the 3 cases with a restricted user ran in the first three only.

## Observations

In this order. A refusal changes nothing here, and the charge of the admission stays:

1. A restricted signer gets `0x120` (`0x2c0b819`), before the weight is read. Only the signer counts: the user who gets the
   weight may be restricted.
2. A weight of `0x0ccccccccccccccc` or more gets `0x154` (`0x2c0b8b8`).
3. The row of the user who gets the weight is looked up at Exchange `+0x968` (`0x2c69be1`). That is the user after the flag
   at payload `+8`, or else the signer. Without a row it is `0x36`, also if the cost is too large or the signer has no money.
4. The weight times 500 must not pass 2^64 and must be below `0x0ccccccccccccccc`, or it is `0x154` (`0x2c69c0d`,
   `0x2c69c2a`). The largest weight is 1,844,674,407,370,955.
5. The balance `0x446bdd0` of the signer must be at least the cost, or it is `0x35` (`0x2c69c5c`). It has the value of
   cross positions at the mark price, less their margin at the leverage or at the cap of DEX `+0x509`. Isolated positions
   do not count. Margin that resting orders hold does not count either, except for the addresses of `0x421a520`. An account
   that does not exist has 0.
6. The signer pays the cost (`0x2c69c91` -> `0x447db40`), in units of 10^-6 USD, so a request costs 0.0005 USD.
7. The cost goes to the fee routes of the tracker at `+0x7d8` (`0x2c69ca9` -> `0x4479590`, first amount 0): each share is
   cut to whole units, and the remainder user gets the rest. The word at tracker `+0x178` grows by the cost times the price
   of the collateral, up to its limit.
8. The unscaled weight is added to row `+0x28` and stops at 2^64 - 1 (`0x2c69cb4`). The money is paid all the same.
9. A weight of 0 is accepted. Steps 6 and 7 run for 0 too, and make accounts for the signer and for each user of the fee
   routes who has none.

Also checked: the class byte at `0x79dd60 + 66` is 2. Only class 3 maps the key of an agent to its owner
([RE-010-i3929-agents](../RE-010-i3929-agents/README.md)), so a key that is an agent pays from its own balance (inferred
from both). The weight dispatcher `0x36c5a80` gives 1 for the tag, which the admission
charges to row `+0x08` ([RE-012-i11361-action-usage-charge](../RE-012-i11361-action-usage-charge/README.md)).

**What it reads.** `verify.py` records every read of the first 0x6000 bytes of the exchange and of the user rows. In all
cases the charge reads only the DEXes (`+0x7c0`), the map of the user rows (`+0x968`) and three parts of the fee tracker at
`+0x7d8`: the shares (`+0x48`), who gets the rest (`+0x98`) and the fee value (`+0x178`). The check of restrictions also
reads the leaders of vaults (`+0xa18`), the restricted users (`+0xb78`) and the owners of sub-accounts (`+0x3ca0`). Only the
fee value is written. Of a user row it reads the address and `+0x28`, and not the class at `+0x3c`. The other words of a fee
schedule, the state of spot from `+0x3f0` ([RE-004-i3913-node-fees](../RE-004-i3913-node-fees/README.md)) and what a builder
got (tracker `+0x138`) are not read. So they change neither the price nor who pays. A schedule decides who gets the fee,
with the shares and the user of the rest.

`results.tsv` has the inputs and what #115 left: the tag (0 if accepted), each balance, the fee value and the rows as
`user:charged:reserved`. A position is `user:size:leverage:isolated`. `verify.py` also checks that no other word of a row
changes, and that exactly the signer and the users of the fee routes are marked at DEX `+0x128`.

## Rust

- `src/hl-node/src/block_actions/reserve_weight.rs` has the steps from 2 on. Step 1 and the charge of 1 are those of every
  action. The balance and the fee routes are the functions that other actions use (`usd::withdrawable`,
  `Venue::post_fee`). `post_fee` was the inner part of `share_fee` and now also runs for 0.
- The reserve is a map in `ReplayLedger`, stored in a new last section of `ledgers.bin`, which is left out if it is empty.
  `main-ledger.bin` was written by hl-node at `a4ad5d854b`, and `older-ledger.bin` at `33e378f808`, before the sections for
  classes, builders of orders, spot trades and the relationships of vaults. Each is the ledger `full()` of the tests in
  `ledgers.rs`, which has every field but those of a start from a state file. For `main-ledger.bin` a vault got children
  first, as `full()` has none. Both load, and encode to the same bytes. The section for failed transfers to the EVM
  ([RE-010-i3912-ee-transfer-queue-115](../RE-010-i3912-ee-transfer-queue-115/README.md)) comes before the reserve. It is
  now also written if it is empty and a reserve follows.
- hl-node has no table of these rows. It answers from what it records, and refuses the block if that does not decide. The
  next section has the reasons.
- `userRateLimit` reports the reserve. Of the ten calls of the row lookup `0x2a8a600`, only the one in the budget
  `0x2b91990` of this reply reads `+0x28`. The other nine take the byte at `+0x3c` (read). The volume, now with that of spot
  trades, counts for `cumVlm` and `nRequestsCap` only
  ([fields](../RE-012-i11361-user-rate-limit-fields/README.md)).
- Both loaders of `ust` rows now take field `r` ([row +0x28](../RE-012-i11358-state-file-locus-ust/README.md)). A state file
  that is written later keeps the `r` it had.

## Who has a row

105 calls insert a row: 22 of `0x26f6bd0`, and 83 of `0x582c250` in a second copy of the code. Blocks run the second one,
`0x54848e0` -> `0x55f4d60` -> `0x54a3a00`
([RE-010-i11358-multi-sig-inner-ledgers](../RE-010-i11358-multi-sig-inner-ledgers/README.md)). `rows.py` finds all of them
and what each is for, and `rows.tsv` has the result:

| Kind | Words of the row that the caller writes | Calls, first and second copy | Whose row | hl-node |
| --- | --- | --- | --- | --- |
| charge | `+0x8`, `+0x30`, `+0x38` | 5 and 10 | the account that pays the weight of an action | records it |
| move | `+0x10` | 1 and 32 | the user of a counted move, also of 0 | records it |
| lookup | none | 1 and 1 | the users of `usdSend` and `withdraw3`, and an address in the vote `M` | records it; refuses that vote |
| sub-account | none | 1 and 2 | a new sub-account | records it |
| class | `+0x3c` | 1 and 2 | who sets the abstraction | records the charge |
| mark | `+0x3e` | 5 and 10 | the receiver of a deposit or of a first send, and the sender who pays for it | records the move or the mark |
| order | `+0x20` | 3 and 8 | the owner of a resting order | recorded a charge, or has its account |
| debit | `+0x18` alone | 2 and 12 | who pays | recorded a charge, or has its account |
| genesis | none | 1 and 2 | who gets a new token | has its spot account |
| vote | none | 2 and 4 | the system address of USDC, in a vote `BB` with an address | has its spot account |

- The words are observed. A call that writes none has the kind of the function of the first copy that shares most
  constants, fields and callees with its own, at least twice as much as the next. 30 of the 55 functions of the second copy
  have such a twin. Their calls have the kinds of the twin, apart from moves whose accrual is inlined there.
- Whose row it is was read for the 22 calls only
  ([RE-012-i11361-user-table-role](../RE-012-i11361-user-table-role/README.md)). That it is the same for the 83 is
  inferred: they are taken for copies of the 22, in part with the accrual and the debit inlined.
- So a user has a row if hl-node recorded one, or if it is a sub-account (one from before
  [RE-010-i11358-sub-account-ust](../RE-010-i11358-sub-account-ust/README.md) has no record) or has the mark of a deposit
  (`0x2c01127`). A user with a perpetual or a spot account and none of these may have a row that is not known here, and
  the block is refused. hl-node never removes an account.
- Any other user has no row, and gets `0x36` (inferred). This is so also if stake, a validator, the fees of a builder or
  the EVM name the user, and for a system address: no kind of call is for these. `userRole` does not answer for them, as a
  precaution of its own. A test has one user of each.
- The vote `BB` with an address runs since `b60e533502`
  ([RE-010-i3912-usdc-contract-ledger-115](../RE-010-i3912-usdc-contract-ledger-115/README.md)). `0x2c552f0` inserts the
  row after its last refusal, for an address and for zero (`0x2c55644`, `0x2c557a1`, read). hl-node makes the spot account
  there, so it refuses the block and does not give `0x36`.
- hl-node does not record the moves of deposits from the EVM and of sends by CoreWriter. Both leave a spot account. An
  action of CoreWriter is not charged: `0x5601be0` gives no expiry to `0x55f4d60`, and only an expired action is charged
  there (`0x3bed1b8`, `0x3bed263`, read). hl-node takes such actions only from users with an account.

## Limits

- `rows.py` sees direct calls and calls through relocated slots. A search for other inserts of rows found none, with the
  limits that it lists ([RE-010-i11358-locus-ust-removal](../RE-010-i11358-locus-ust-removal/README.md)).
- hl-node refuses the block, and does not guess:
  - without a market or the terms of trades, because the price and the fee routes are part of those;
  - if the user who gets the weight has no row here, but has an account, or if the ledger is from an hl-node that did not
    record all rows. #115 sells the weight or gives `0x36`, and hl-node cannot tell which;
  - on a state started from a #115 state file, whose balances and fee routes hl-node does not use.
- A signer without a row is admitted by hl-node for any action of class 2. #115 refuses it with `0x36` before the action,
  unless one of three tables has the key ([RE-010-i3929-agents](../RE-010-i3929-agents/README.md)). This was so before.
- A data directory that an earlier hl-node started from a state file has no reserve. It goes on, and reports 0. The state
  file it writes still has the old `r`.
- The cases have at most one position for each account. More of them:
  [RE-001-node115-quantity-source](../RE-001-node115-quantity-source/README.md).
- The action delayer `0x3becda0` runs before the arm in `0x55f4d60` and can charge four more times the weight. hl-node has
  no delayer for any action.
- The mark at DEX `+0x128` is not kept in hl-node, for this action as for others that move money.
- The limit of the cost is 922 billion USD. The cases near it, and those near a reserve of 2^64 - 1, are there because the
  code decides them.
- No byte window and no change of a progress gate.

## Controls

`verify.py` changes 18 bytes of the interpreted target and `rows.py` 3 bytes of the code that it reads, one at a time.
`mutants.py` changes 28 places of the Rust sources, one at a time, and runs the tests of the packet. Each change is
detected (`offline.log`). `mutants.py` builds hl-node again
for each change, so it takes longer than the rest.

The limit `cost < 0x0ccccccccccccccc` could be `<=` without a visible difference: the limit is not a multiple of 500.

## Reproduce

From the repository root, Python 3 with capstone and Rust 1.95.0. `verify.py` and `rows.py` need about ten seconds each on
one core.

```sh
p=research/work-items/RE-010-i3924-reserve-request-weight-blocks
python3 -B "$p/verify.py"
python3 -B "$p/rows.py"
python3 -B "$p/mutants.py"
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- reserve_weight ledgers::tests
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test reserve_request_weight --test multi_sig_execution_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: 8 unit tests and 5 tests of signed blocks for this action, and the other suites of hl-node named in
  [offline.log](offline.log), pass on the merged sources. One test of main took the section of the classes for the last
  one, and fails on the sources of `a4ad5d854b` too. It now takes the two later sections out first. The suites that are for
  Linux only did not run, as the machine was arm64 macOS. The log says how hl-node was built there.
- Proof of change: at `a4ad5d854b` a block with this action is refused with "reserveRequestWeight is not implemented", and
  `userRateLimit` has no reserve. Now the same signed blocks run, also with a restart after each block, and the reply over
  HTTP has the reserve.
- Runtime logs: [offline.log](offline.log) has the commands, the results before and after, the controls and the environment.

Next: `sendAsset` (arm 69), whose executor `0x2c343b0` is not recovered.
