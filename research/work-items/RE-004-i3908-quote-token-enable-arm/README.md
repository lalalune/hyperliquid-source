# RE-004 #3908: spotDeploy's enableQuoteToken arm 0x2c52d30, run from #115 bytes

- Component ID: `assets` (issue #3908; the arm that leads to the `quote_token_to_status` writer of
  [RE-004-i3908-quote-token-status](../RE-004-i3908-quote-token-status/README.md))
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: packet written on origin/main `f1f5ddf047`
- Claim status: observation (emulated #115 bytes) plus a differential comparison with hl-node's
  new `QuoteTokenState::enable_arm`; two callees are stubs at their ABI boundary (below)
- Scope included: `0x2c52d30` (FDE `..0x2c53543`) from its entry to its call of `0x3c497c0`
  and that call's result, with the callees it reaches on the way
- Excluded: the bodies of the stake requirement `0x2c59480` and of the spot price
  `0x3c11570` (stubbed; modelled elsewhere, see Method); what the arm does after `0x3c497c0`
  answers `0x1a2` (`0x2c5315d`..: slots `0x64e7cd0`/`0x64e7cd8`/`0x64e6b48`/`0x64e7ce0`/`0x64e7ce8`,
  `0x2c53850`, `0x3ce39d0`); the handler `0x2948700`'s own checks before its jump table
  (`0x2c58950`, `0x2c57b00`); the override caller `0x28cf50e`; the meaning of exchange `+0x80`;
  byte identity. No gate change.

## Static observations

- spotDeploy's handler `0x2948700` arm 14 checks the token against SpotMeta's rows
  (`0x2948987`) and calls `0x2c52d30(out, exchange, sender address, token, r8d = 0)` at
  `0x29489a2`. The arm passes its `r8b` unchanged to `0x3c497c0` (`0x2c52d6f`, `0x2c5312a`).
- Rodata: `0x458dc8` = -1.0, `0x4592d8` = 0.2, `0x458fe8` = -0.2; the texts at `0x60e4ab`,
  `0x60e489`, `0x60e46a`, `0x458280` (below).
- GOT slots (RELA): `0x64e4e90` -> `0x3c11570` (spot price), `0x64e7168` -> `0x3c49360` (price
  scale), `0x64e7cc8` -> `0x3c497c0` (enable), `0x64e4e38` -> `0x36c8430` (active-epoch
  signer, used by `0x22c08f0`).
- `0x3c49360(SpotMeta, token)` = 10^(row 0 `+0x49` - token row `+0x48`): USDC's wei decimals
  minus the token's sz decimals. A negative difference panics at `l1/src/spot_meta.rs:1055:9`
  (`0x64df848`), an overflowing power at `1074:69`.

## Method

[emulate.py](emulate.py) runs `0x2c52d30` with `tools/x86_115.py`. From #115 bytes: the arm,
the error drop `0x2c94f00`, the quote-token set `0x451eae0` (and `0x3dc5dd0`, `0x37c18f0`, the
sorts, `0x39003e0`), the sender filter `0x22c08f0` with `0x36c8430`, the set removal
`0x243eea0`, the set drops `0x2444c50`/`0x2476150`, the best-price reader `0x22f6600`, the scale
`0x3c49360` and the enable `0x3c497c0` with all its callees. Python serves the jemalloc slots,
`memcpy`/`memmove` and the panic entries (Location records decoded).

Stubbed at the ABI boundary, arguments recorded per row:

- `0x2c59480(out, exchange, &sender, additional)` (direct call at `0x2c52f4d`), whose body is
  `src/exchange/src/stake_requirement.rs` (RE-010): it answers the tag the case chooses
  (`0x1a2` or `0x11a`); the row records the sender and the `additional` byte (1 is
  `Some(SpotQuoteToken)`, 4 is `None`).
- slot `0x64e4e90` -> `0x3c11570(exchange + 0x80, pair, exchange + 0x3ad8)` (RE-004
  vlm-accounting spot-books): it answers the price the case chooses; the row records the pairs
  asked.

Layouts (from this and earlier packets): exchange `+0x60` the block time (12 bytes, the layout
of RE-010-node115-exchange-spot-stake), `+0x80` a byte, `+0x90` SpotMeta (pairs `+0x98`/`+0xa0`,
32 bytes, quote at `+8`; rows `+0xb0`/`+0xb8`, 0x158 bytes), `+0xb9a` the chain byte,
`+0x358`/`+0x378` the first-enabled and status maps, `+0x3ae0`/`+0x3ae8` the books (0x120
bytes; sides at `+0xa8` and `+0xc8`, a VecDeque of 0x88-byte levels keyed by price, as in
RE-006-node115-orderbook-best-prices), `+0x3f08` the validator snapshots. Token rows: name
`+0x38`/`+0x40`, sz decimals `+0x48`, wei decimals `+0x49`, listed pairs `+0x58`/`+0x60`, fee
share `+0x118`, deployer flag `+0x142` and address `+0x143`.

[states.tsv](states.tsv): 14 tokens, 13 pairs plus optional extra quoted pairs, three senders
(U, V, the zero address), 17 states (sender, extra pairs, chain 3 or 2, a token renamed
`USDT0`, book sides both set / A empty / B empty / A keyed 0 / negative keys / only 8 books,
exchange `+0x80` = 0, a disabled status row, the sender as active-epoch validator). Operations:
tokens 0..13 and 999, each with prices 1, 1.2, 1.2 + 1 unit, 0.8, 0.8 - 1 unit, 0 and
2^64 - 1 times the token's scale and stake answer `0x1a2`, and price 1 with stake answer
`0x11a`: 17 x 120 = 2,040 rows ([cases.tsv](cases.tsv)).

## Observations (emulated #115 bytes)

In order:

1. Exchange `+0x80` zero: `0x10a`.
2. A token past the rows panics at `l1/src/spot_meta.rs:119:33`.
3. The token's listed pairs are walked until one is quoted in USDC (an index past the pairs
   panics at `590:25` when reached); none: `0xee` "quote token must have USDC pair".
4. The quote tokens of all pairs (`0x451eae0`: not token 0, not IDs up to `0x56e` on chain 2,
   not a token named `USDT0`) are filtered to those deployed by the sender (`0x22c08f0`: by
   address; for the zero address or the active-epoch validator signer, those without a
   deployer). `0x243eea0` removes the token; anything left: `0xee` "can deploy at most one
   quote token". The arm does not compare the sender with the token's own deployer (U enables
   V's DQ in `base_U`).
5. `0x2c59480(out, exchange, sender, 3 * removed + 1)`: `additional` is `Some(SpotQuoteToken)`
   unless the token was in the sender's set (`None`). Any answer but `0x1a2` is returned.
6. The USDC pair past the books panics at `l1/src/books.rs:14:16`.
7. Side A's best key (`0x22f6600`) zero: `0xee` "quote token has empty book side" (a side whose
   first level is keyed 0 counts as empty; negative keys are taken by absolute value).
8. `d = price(pair) / scale(token) + -1.0` in f64 (u64 values converted exactly); unless
   `0.2 >= d`: `0xee` "quote token price too far from 1".
9. Side B zero: the empty-side refusal.
10. The price is asked again; unless `d >= -0.2`: the price refusal. In f64, 1.2 x and 0.8 x
    the scale are accepted; one unit above or below is refused.
11. `0x3c497c0(out, SpotMeta, token, &time, override)` with the block time from `+0x60`; its
    refusals are returned unchanged (`0x101`, fee share, "quote token not allowed"); on
    `0x1a2` the run stops at `0x2c5315d`.

Outcomes ([summary.json](summary.json)): 106 enabled, 120 `0x10a`, 95 `0x11a` from the stake
stub, 384 no USDC pair, 520 at most one, 184 empty side, 240 price too far, 33 `0x101`, 15 fee
share, 3 not allowed; panics 128 at 119:33, 128 at 590:25, 35 at books.rs:14:16, 49 at
1055:9. Stake calls: U/1 560, U/4 24, V/1 160, V/4 8, Z/4 8.

## Comparison with hl-node

`src/hl-node/src/quote_tokens.rs` gains `QuoteTokenState::enable_arm` (items 1-11, then the
existing `enable`), with `EnableArmInputs`/`QuoteRow` and the scale `price_scale`. The sender's
quote tokens are an input; the test computes them with
`exchange::stake_requirement::spot_quote_stake_entries` (the RE-010 model of `0x22c08f0`, here
checked on a second caller). The stake requirement and the price are closures. The test
`enable_arm_checks_as_0x2c52d30` runs all 2,040 rows and compares the outcome (tag, text or
panic), the stake call (sender and `additional`), the pairs whose price was asked, and both
maps after.

## Controls

`emulate.py --self-test` re-derives cases.tsv and applies 9 target byte patches: the `+0x80`
test inverted (`0x2c52d61`, 2,040 rows), the USDC quote compared with 1 (`0x2c52df6`, 1,280),
the set test inverted (`0x2c52ef6`, 1,280), `inc` -> `dec` for `additional` (`0x2c52f43`,
760), side A test inverted (`0x2c52faa`, 630), upper bound `jae` -> `jb` (`0x2c5304a`, 441), side
B test inverted (`0x2c53072`, 309), lower bound `jae` -> `jb` (`0x2c530ff`, 265), the books bound
`jae` -> `jbe` (`0x2c52f69`, halts on a read past the books). [mutations.sh](mutations.sh)
applies 9 mutations to `enable_arm` (flag ignored, set not reduced by the token, `additional`
always set, stake refusal ignored, side B tested first, band 0.25, lower band 0.3, scale from
wei decimals, second price test dropped); each fails the test ([offline.log](offline.log)). A
strict upper bound (`>` for `>=`) was also tried and is not detected: it cannot differ, since
`q - 1.0` is exact for a quotient `q` in [0.5, 2) and so a multiple of 2^-53, which the doubles
0.2 and -0.2 are not.

## Reproduce

```sh
P=research/work-items/RE-004-i3908-quote-token-enable-arm
python3 $P/verify.py
bash $P/mutations.sh
python3 -m unittest tests.test_assets_quote_token_enable_arm_115 -v
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib quote_tokens
(cd $P && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the outputs. Python 3.12.3, rustc 1.95.0.

## Limits and next step

The stake requirement and the spot price are stubs here; hl-node keeps no spot books, prices,
stake or validator snapshots, so `NodeEngine::enable_quote_token` still takes the enable's inputs
directly and blocks do not reach the arm. Not exercised: the override (1, from `0x28cf50e`),
chains 0 and 1, a scale overflow (1074:69), trees for the maps (covered by the earlier packet).
Static lead for that step: on `0x1a2` the arm calls `0x3c47ae0` (slot `0x64e7cd0`) with
SpotMeta, the word at exchange `+0x88` and the token; `0x3c47ae0` walks the listed pairs of
token row `+0x88` for one quoted in the token and returns (found, pair). Inferred, not
established: exchange `+0x80`/`+0x88` is an `Option<Token>` (its tag is the `0x10a` test), and
the arm then makes sure that token has a pair quoted in the new quote token. Next: what the arm
does after the enable (`0x2c5315d`..: slots `0x64e7cd0`, `0x64e7cd8`
(`0x420e860`, the spot quote lookup), `0x64e6b48`, `0x3ce39d0`, and the `0x64e7ce0`/`0x2c53850`
path), and the handler's checks `0x2c58950`/`0x2c57b00`.
