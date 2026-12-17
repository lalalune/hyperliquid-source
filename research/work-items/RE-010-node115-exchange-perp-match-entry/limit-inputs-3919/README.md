# RE-010 #3919 · Fee input to both perpetual match limits

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed `653971e006cd3de19f5b8c08e3fc9ec3a9f15871`. The refreshed base in
[offline.log](offline.log) includes the same [sizing](../match-size-3919/)
source. Its callback takes a user and side. The only direct exchange
call to `perp_trade_limits` constructs a resting request. What supplies
`TradeRequest.fee_rate` on the first cross?

## Observations from static.log (ELF VAs)

At 0x23ecf75 RDX points to the checked 0x110-byte slab head and R8 to
rsp+0xb80. The level price overwrites rsp+0xbd0, so the saved price
at 0x23f553a is the level key magnitude. R9 carries the live quantity.
The maker fee call at 0x23f56e0 precedes 0x23f570c. A zero maker limit
skips the second pair at 0x23f57c5 and 0x23f57f0.

| Fee block at rsp+0x1b0 | Maker | Taker |
| --- | --- | --- |
| +0 optional pointer, null on first word 2^63 | slab +0x78 | descriptor +0x10 |
| +8, +0x10 | global asset, exchange +0x7d8 | same |
| +0x18 user, 20 bytes | slab +0xf8 | descriptor +0x60 |
| +0x2c, +0x2d, +0x2e | exchange +0xb9a, 0, side XOR 1 | same mode, 1, side |

Slot 0x64e5b18 resolves to 0x4487fa0. It forwards role and mode to
quote input +0x3c and +0x3d respectively. The store at 0x448804f sets
quote +0x18 to **1,000,000,000**. At 0x4488080 the [quote](../../RE-010-node115-netting-fees/)
writes from rsp+0x60. The load at 0x448808d selects rsp+0xc0, hence
**debit +0x60**. Rebate +0x68 is separate. PUNPCKLDQ and SUBPD recover
the low u32 and high u32 times 2^32 using biases 2^52 and 2^84.
ADDSD rounds their sum to binary64 and DIVSD divides by 1e9.

Both calls through 0x64e5b20 preserve this XMM0 into 0x447fea1.
R9 points at the zero descriptor at 0x4553c0. Six pushes, 0x208 local
bytes and the return address place the caller's zero stack word at
+0x240. Its clear low bit leaves R14 zero at 0x448033c, ignoring +0x248.

## Mapping to the existing exchange caller

* In `place_perp_limit` the crossing continuation receives the exchange,
  admission, book argument and entry. Use `entry.pending.order` for user,
  side, asset and initial live lots. Both [limit requests](../../RE-010-node115-exchange-perp-trade-limits/)
  use `entry.price.0`, `TradeKind::Match`, `extra_balance: None` and
  `fee_rate = (quote.debit as f64) / 1e9` for the corresponding role.
* On the unchanged book, `ex.perp_books.get(&asset)` exposes
  `Book::open_orders()` in price-time order. The first opposite row at
  that price supplies user, sz and reduce_only. Only a reducing maker
  needs the DEX funding account's `positions[asset.0].size` (zero on
  absence), as in perp_pretrade.rs with the maker key.
* The outer handler supplies mode_b9a and the request carries the taker
  builder. Admission accounts expose sub_accounts, fees, referred and
  referrals.volume_rows, the inputs used in action-dispatch/src/vault/netting.rs.
  Its Quotes and Scale are crate-private and the quote models absent
  builders. OrderRecord lacks the maker builder. Named DEX fee scales
  also need a verified source for this book. No blanket zero-rate default.

## Offline reproduction from the repository root

```sh
p=research/work-items/RE-010-node115-exchange-perp-match-entry/limit-inputs-3919
make index fde-index
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/probe.py" | diff - "$p/static.log"
git rev-parse HEAD
git grep -n -E 'TradeRequest::resting|TradeKind::Match|perp_trade_limits\(' -- src/exchange/src
rustc +stable -V
cargo +stable -V
CARGO_TARGET_DIR="$PWD/work/args3919/target" cargo +stable test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --lib netting_fee_records_match_the_interpreted_no_builder_path -- --test-threads=1
export CARGO_TARGET_DIR="$PWD/work/args3919/exchange"
cargo +stable test --offline --locked --manifest-path src/exchange/Cargo.toml --test trading trade_limits_ -- --test-threads=1
cargo +stable test --offline --locked --manifest-path src/exchange/Cargo.toml --test perp_match_size -- --test-threads=1
```

The probe retains selected instructions and constants without operand
masks. FDEs bound disassembly only. The existing quote test checks all
1,536 no-builder rows. Their output pairs exercise conversion only,
since their original notionals vary. Five extra unsigned boundaries
bring the comparison to 1,541 cases. Net charge disagrees 299 times,
even after flooring at zero 85 remain. Flipping bit 3 of the extracted
load displacement changes 733 results. Signed conversion differs on
nine. Unsigned debit agrees throughout. First differences in static.log
give zero-based row, debit, rebate, reconstructed and alternative rates.

Seven focused Rust tests passed separately. offline.log keeps stdout
without blank lines. The match test warned about an unused Address import.
No captured execution, full callback replay, binary identity or gate claim.
Next trace the maker +0x78 producer and its lifetime through insertion.
