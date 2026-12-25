# RE-004 #3908: how node #115 registers a spot pair (0x2c53850)

- Component ID: `assets` (issue #3908; replaces the stub that
  [RE-004-i3908-quote-token-post-enable](../RE-004-i3908-quote-token-post-enable/README.md)
  left for this function)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main `b73c39ccdb`
- Claim status: observation (emulated #115 bytes) plus a differential comparison with the new
  `src/hl-node/src/spot_pairs.rs`
- Scope included: `0x2c53850` (FDE `..0x2c5418b`, 2,363 B) to its return, with its callees from
  #115 bytes: `0x3c484f0` (append the pair), `0x2c4e2c0` (what a pair costs), `0x3be5790` (auction
  price), `0x3bf4fa0`, `0x36c8430`, `0x421e9d0`, `0x23e6390` (new book), `0x3bf4b00`,
  `0x3bfa910`, `0x2dbaf90`, `0x24247b0`, `0x421b2e0`; its callers `0x2c56940` (spotDeploy's
  `registerSpot` guard) and `0x2c52d30` (`enableQuoteToken`)
- Excluded: the caller `0x2c5d4b0` (outcome code, exchange's); the timed and recording copies
  `0x55c4cc0` and `0x55c5530`; the event id reader `0x421dc00` (exchange dword `+0` is kept 0);
  B-tree forms of the user, fee and status maps; byte identity. No gate change.

## Earlier work used

`0x3c484f0` was matched by [RE-004-first-spot-115](../RE-004-first-spot-115/README.md), `0x2c56940`
by [RE-010-node115-dispatch-spot-pairs](../RE-010-node115-dispatch-spot-pairs/README.md) and
`0x2c4e2c0` by [RE-010-node115-deploy-admission](../RE-010-node115-deploy-admission/README.md). The
reservation, debit, fee entry and event are those of
[RE-007-i3920-register-asset-transfer](../RE-007-i3920-register-asset-transfer/README.md); its
user-table helpers are imported here and hl-node's `pay_registration_fee` is reused. None of them
runs `0x2c53850`.

## What it does

`0x2c53850(out, exchange, &sender, &(base, quote), &price)`:

1. `base` past the token rows panics (`l1/src/spot_meta.rs:119:33`).
2. The base token has no pair (row `+0x60` is 0): the sender must be its deployer (row
   `+0x142`/`+0x143`), else `0xef`. The zero address, and a sender that `0x36c8430` finds among the
   active epoch's validator signers, count as "no deployer". Nothing is paid.
3. It has one: **the sender is not compared with the deployer**. `0x2c4e2c0` prices the pair from
   the auction at exchange `+0x3a80` (both flags clear, no limit). The zero address pays nothing;
   otherwise `0x190` without an auction, `0x18c` when it was won already (first byte 1), `0x18d`
   before its bucket starts, `0xc4` when the start price is under the floor, `0x18f` when hold +
   price exceeds the sender's total in the auction's token.
4. `0x3c484f0` appends `(base, quote, exchange time)` and lists the index for the base token only.
   Its refusals (`0xee`), in order: "too many spots" (more than 99,998 pairs), "cannot use same
   base and quote token", "cannot use USDC as base token", "token is not quote token" (status
   absent or 1), "unexpected first spot asset" (the first pair must have base 1 named PURR),
   "duplicate spot asset" (either orientation).
5. The price becomes a `u64` with (quote wei decimals - base sz decimals) digits (`0x421e9d0`
   mode 1; a negative difference panics at `1055:9`). A refusal or zero answers `0x152` and takes
   the pair and its listing back (`0x2c53e05`..`0x2c53e3f`).
6. A book is appended at `+0x3ad8`: empty sides, `+0x108` = that price, `+0x110` = the pair.
7. If step 3 gave a price: reserve (`0x3bf4b00`; failure is `0x18f`), mark the auction won (`+0x3a80`
   = 1, `+0x3a88` = the price), debit, add the price to `token_fees_collected` (`+0x5b0`, saturating
   with an alert), and write the ledger event of tag `0x8000000000000013`.
8. Tag `0x1a2`, the pair's index at `+8`.

`0x2c56940` (`registerSpot`) checks base past the rows (`0xfa`), base 0, quote past the rows
(`0xfa`), then calls with price 1.0.

**No undo after step 6.** A reservation that fails at `0x2c54085` returns `0x18f` with the pair and
the book kept. Step 3 made the same balance check, so in these runs only an auction token past the
token rows at price 0 gets there (48 rows, auction `past_free`). Whether a chain can hold such an
auction is not established.

## Method

[emulate.py](emulate.py) builds the state in memory ([states.tsv](states.tsv)) and runs three
entries: `spot` (`0x2c56940`), `direct` (`0x2c53850` with a chosen price) and `arm` (`0x2c52d30`
with the state of the post-enable packet and this function real). Python serves the allocator,
libc `mem*`, the panic entries and the alert `0x4524e40` (its argument recorded); in `arm` also the
stake requirement `0x2c59480` and the spot price slot `0x64e4e90`. Two lazy globals are served as
initialised (`0x64f01d8`; `0x64fd958` with the words its constructor writes). The four fs-relative
instructions of `0x23e6390` read a TLS block in the heap. Times come from `0x14c2c50`. The emulator
adds two 32-bit forms that `tools/x86_115.py` refuses (`cvtsi2sd`, `mul`).

After each run it requires that no other exchange byte, old pair, old book or token row changed,
that the new pair carries the exchange time, and that the new book's words are those of an empty
book.

[cases.tsv](cases.tsv), 1,503 rows: every (base, quote) of ten tokens and 999 for a deployer, another
deployer, the zero address and a validator signer (484); two paid pairs over 8 auctions, 5 times
and 6 wallets (480); fee map forms (27); first pair and pair cap (74); chosen prices and direct
indices (54); the arm (384). With them every instruction of `0x2c53850` runs except the
event id call (`0x2c53c6e`), the panic exits and the unwind pads.

## Observations

[summary.json](summary.json) counts the outcomes. Examples: AQ/GQ by V, who is not AQ's
deployer, a third into the auction (500,000 to 100,000): pair 3 at 10^16, 366,666 raw USDC debited and
collected, auction `1/366666`. A price of 1e-12 at 8 digits is refused (it rounds to 0), 1e-11 is
refused as not integral. The arm at price 0 or `u64::MAX` answers `0x152` and leaves no pair.

## Comparison with hl-node

`src/hl-node/src/spot_pairs.rs`: `SpotPairs::register_spot` (`0x2c56940`), `register` (`0x2c53850`),
`add_pair` (`0x3c484f0`) and `list_native_pair` (`0x2c5315d`..`0x2c53543`, composing the earlier
`native_pair` and `copy_reserve` with the registration). It reuses `pay_registration_fee`,
`scale_decimal_to_u64` and the auction quote of `action_dispatch::gossip_bid::Slot` (its `quote` is
now public). `pairs_register_as_0x2c53850` runs all 1,503 rows and compares the answer or panic,
index, new pairs, listings, books, auction, every balance, the collected fees, the alert, the event
(user, token name, amount bits) and the reserve accumulators.

The post-enable packet's `add` stub (append the pair, list it for the native token) did what the
real function does to those two tables; the stub left out the book, the status test and the
"duplicate" and "same token" refusals (AQ as native and quote is refused with `0xee`).

This also bounds that packet's side note on `node115_assets::SpotMeta::spot_for_token_and_quote`
(searches all pairs) and `0x3c47ae0` (searches the token's listed pairs). `0x3c484f0` lists each
appended pair for its base and step 5 removes both, so pairs made here keep the two searches equal.
Inference, not shown: that no other #115 code or a loaded state breaks this.

## Controls

`emulate.py --self-test` re-derives cases.tsv and applies 13 target byte patches; each changes rows or
stops the run. [mutations.sh](mutations.sh) applies 15 mutations to `spot_pairs.rs`; results in
[offline.log](offline.log).

## Reproduce

```sh
P=research/work-items/RE-004-i3908-spot-pair-registration
python3 $P/verify.py
bash $P/mutations.sh
python3 -m unittest tests.test_assets_spot_pair_registration_115 -v
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib spot_pairs
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, rustc 1.95.0.

## Limits and next step

hl-node's blocks do not decode `spotDeploy` and its state holds no pairs, so nothing calls
`SpotPairs` yet. Next: the arm of `0x2948700` that calls `0x2c56940` (what it checks before), then
`SpotPairs` in hl-node's ledgers with `registerSpot` routed to it.
