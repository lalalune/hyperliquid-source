# RE-004 #3908: a spotSend whose new-account fee is paid, run from #115 bytes

- Component ID: `assets` (issue #3908, remaining-work item "Follow one spot amount through #115":
  the fee for a new account, paid from a spot balance)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: packet written on origin/main `5de5e7f0fb` on top of
  [RE-004-i3908-spot-send-settle](../RE-004-i3908-spot-send-settle/README.md)
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  `spot_send::send` (new `pay_fee`)
- Scope included: `0x2bfd360` with a non-empty `quote_token_to_status`, so that `0x2bfc4e0`
  (FDE `..0x2bfcecd`) chooses a token and `0x2bfbe20` (FDE `..0x2bfc4d2`) takes the fee: `0x3c49360`
  (slot `0x64e7168`, FDE `..0x3c49433`), `0x4217e60` (FDE `..0x4217f8b`), the hold `0x3bf4b00`
  (slot `0x64e5af8`), the debit `0x3bfa910` with `0x434f660`, the price lookup `0x3bf61d0` (no pair,
  no price), the accrual `0x2a8a8e0`, `token_fees_collected` through `0x2dbaf90` (FDE `..0x2dbb373`),
  `0x24c5280`, `0x24247b0`, the record marks (`0x26f6bd0`), `0x2c01570`, then the transfer and the
  event as in the settle packet.
- Excluded: kind 2 (a perpetual DEX pays, `0x2bfcbb0`, `0x2a82ea0`; there are no perp DEXes in
  these states); prices (no token is in a spot pair, so a fee in a token other than USDC accrues 0);
  the event's content; maps deeper than one leaf; byte identity. No gate change.

## Method

[emulate.py](emulate.py) reuses the settle packet's machine (`tools/x86_115.py`; Python serves
only libc, the allocator, `realloc` and the scaler `0x421e9d0`) and adds, in this packet only:

- `quote_token_to_status` at exchange `+0x378` in both forms #115 reads: `VecDeque<(u64, u8)>` with
  16-byte rows (`cap, buf, head, len`; searched by `0x4556d70`), or `BTreeMap<u64, u8>` behind the
  `i64::MIN` tag (root `+0x380`, height `+0x388`, length `+0x390`; leaf keys `+8`, length `+0x62`,
  values `+0x64`, edges `+0x70`; searched inline at `0x2bfc562`).
- The sz decimals of the ten token rows (`+0x48` of the 0x158-byte row; wei decimals are at
  `+0x49`). The settle packet left `+0x48` as filler because nothing before read it.
- `token_fees_collected` at exchange `+0x5b0` = spot clearinghouse (`+0x80`) `+0x530`, the field
  `SPOT_CLEARINGHOUSE_DEBUG_FIELDS` names in `src/clearinghouse`. It is the same hybrid with
  16-byte `(token, units)` deque rows, tree values at leaf `+0x60` and length at `+0xba`;
  `0x2dbaf90` rewrites a tree under 32 entries into the deque (`cmp rax, 0x20` at `0x2dbafbf`).
  These four fields are now read and listed; they are no longer zero fields.
- The overflow panic entry `0x1681e40` (GOT `0x64df848`) raises like the sibling's panic entries.

Corpus ([states.tsv](states.tsv), [cases.tsv](cases.tsv)): 19 states x 10 sends x 3 receivers
(`N` new, `K` a spot user without balance, `C` new) = 570 rows. The states vary the quote map
(USDC, ABC, both, USDC with status 1, none of status 0, PURR, HYPE, four tokens; tree and deque),
the sender's balances (a poor sender), prior `token_fees_collected` (deque, tree, near `u64::MAX`),
the records (two, unpaid sender, none) and the sz decimals (ABC with sz 9 > USDC's wei 8, sz 2).

## Observations (emulated #115 bytes)

1. Which token: if the token sent has status 0, only it is tried (`0x2bfc618`); otherwise every
   token of status 0 in key order (`0x3d71740`). A token of status 1 never pays (`q_off`,
   `q_usdc_off_abc`).
2. How much: `units = fee * 100 * 10^(wei - sz) / 10^(wei of USDC - sz)` rounded down
   (`0x4217e60` with `ecx = 0` at `0x2bfca9a`), i.e. one whole token for the 1 USD fee: 1e8 units of
   USDC, 100 of ABC (wei 2), 100,000 of PURR (wei 5), 1e8 of HYPE. With `fee = 1,000,000` the
   division is always exact, so the rounding direction is not observable from spotSend.
3. Whether it fits: the hold plus `units` (plus the amount, for the token sent, `0x2bfcab9`) must
   fit the total (`0x3bf4fa0` at `0x2bfcb17`). Else, with no perp DEX, the next token is tried.
4. No token pays: `0x105` whose text names the single token tried (`USDC`, `ABC`, `PURR`) or is
   `quote token (e.g., 1 USDC or USDT)` (`0x60e27e`) and whose vector lists the `(token, units)`
   tried; nothing changes (104 rows).
5. Taking it (`0x2bfbe20`, kind 1): the units go on hold (`0x3bf4b00`) and are debited
   (`0x3bfa910`). For USDC the debit carries no price and the record accrues `-units/100/10,000`
   (`-100`); for another token the debit's price is `10^(wei of USDC - sz)` from `0x3c49360`, so a
   row with `entry_ntl` 0 gets `new_total * price / 10^(wei - sz)` through `0x434f660`
   (`500 ABC - 100` leaves `400:0:400000000`), and with no price the record accrues 0.
6. The units are added to `token_fees_collected[token]` (`add` at `0x2bfc177`), saturating with an
   alert at `0x2bfc358` (`q_fees_max`: `u64::MAX - 5 + 1e8` stays `u64::MAX`).
7. The sender's mark (record `+0x3e`) is set to 0 (`0x2bfc27f`); an unpaid sender (`q_unpaid`) is
   charged even towards an existing account and is marked paid afterwards. A receiver's mark is not
   touched in these rows (`q_records_two`: `K` stays 1).
8. A token whose sz decimals exceed USDC's wei decimals panics in `0x3c49360`
   ("attempt to subtract with overflow", `l1/src/spot_meta.rs`), 18 rows of `q_abc_sz9`; sends
   without a fee in that state settle.
9. The fee is paid before the amount moves, so a send of the whole balance with a fee in the same
   token answers `0x105` (`USDC 9`, `ABC 5`), and a send of 8 USDC plus a 1 USDC fee leaves the total
   equal to the 1 USDC already on hold.

Outcome mix (summary.json): 382 `0x1a2` (223 with the fee paid), 104 `0x105`, 66 `0x106` (HYPE
without a HYPE balance), 18 panics.

## Comparison with hl-node

`hl-node` gains `pay_fee` in `src/hl-node/src/spot_send.rs` (items 1-3, 5-7) behind a
`quote_token_to_status` argument. The test `spot_send_fee_is_paid_as_0x2bfc4e0_and_0x2bfbe20` runs
`send` on all 570 rows and compares the tag, every balance row of both users, `token_fees_collected`
and the sender's mark: 223 fee paid, 159 without a fee, 104 `0x105`, 66 `0x106`, 18 panics (hl-node
refuses the block), all agree. hl-node does not store `quote_token_to_status` yet (nothing it runs
writes it), so its block actions still pass `None` and refuse a block with such a fee as before.
Kind 2 is refused as not implemented when the sender has a perp account. hl-node keeps no record
value (`+0x968 +0x10`).

Mutation controls on hl-node (offline.log): trying every quote token even when the sent token is
one, no `entry_ntl` on a non-USDC fee, no `token_fees_collected`, no hold of the fee, and not adding
the amount for the sent token each fail the test. Rounding up (item 2) is not detected, as expected.

## Controls

`emulate.py --self-test` patches 7 target bytes; each changes `cases.tsv` or halts: `0x2bfc61a`
(status compared with 1), `0x2bfc911` (fee x 101), `0x2bfcd54` (kind 2 written for kind 1),
`0x2bfc178` (`add` -> `sub` on `token_fees_collected`), `0x2bfc0ed` (USDC fee / 200 for the
accrual), `0x2bfc282` (sender mark 1), `0x3c49389` (USDC wei minus the token's wei).

## Reproduce

```sh
P=research/work-items/RE-004-i3908-spot-send-fee-paid
python3 $P/verify.py
python3 -m unittest tests.test_assets_spot_send_fee_paid_115 -v
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib spot_send
(cd $P && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the outputs. Python 3.12.3, rustc 1.95.0.

## Limits and next step

Kind 2 (`0x2bfcbb0`: perp DEXes of form `+0x378 == i64::MIN` whose collateral is the token, with
what may leave the account, slot `0x64e5078`, at least `ceil(units / 100)`; then `0x2a82ea0`), a
price for the fee token (`0x3bf61d0`, `0x434f790`, the PURR/`HYPE` sign check at `0x2bfbffb` and the
1e16 cap at `0x2bfc128`), the `r9` mark of the receiver (`0x2bfc2a7`) and what writes
`quote_token_to_status` are next. hl-node should store `quote_token_to_status` once its writer
is known.
