# RE-004 #3908: what spotDeploy's enableQuoteToken arm 0x2c52d30 does after the enable

- Component ID: `assets` (issue #3908; continues
  [RE-004-i3908-quote-token-enable-arm](../RE-004-i3908-quote-token-enable-arm/README.md),
  which stopped at `0x2c5315d`)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: packet written on origin/main `50468370a4` (with the arm packet, merged as #12770), rebased onto `c674feee78`
- Claim status: observation (emulated #115 bytes) plus a differential comparison with hl-node's
  new `native_pair` / `copy_reserve`; the pair registration `0x2c53850` is a stub (below)
- Scope included: `0x2c52d30` (FDE `..0x2c53543`) from `0x2c5315d` (the enable `0x3c497c0`
  answered `0x1a2`) to its return, with `0x3c47ae0`, `0x3c49df0`, `0x2cac7d0`, `0x4303f20`
  (and `0x5c43c60`, `0x42320d0`), `0x2cac8c0`, `0x420e860` (and `0x4551e90`), `0x420e760`,
  `0x3ce39d0` and their callees
- Excluded: the body of the pair registration `0x2c53850` (2,363 B; FDE `..0x2c5418b`); the
  stake requirement and spot price stubs of the arm packet; the meaning of the reserve
  accumulator fields; the override caller `0x28cf50e`; byte identity. No gate change.

## Static observations

Slots (RELA): `0x64e7cd0` -> `0x3c47ae0`, `0x64e7ce0` -> `0x3c49df0`, `0x64e7ce8` -> `0x4303f20`,
`0x64e7cd8` -> `0x420e860`, `0x64e6b48` -> `0x420e760`. FDEs: `0x3c47ae0` 121 B, `0x3c49df0`
122 B, `0x2cac7d0` 239 B, `0x2cac8c0` 187 B, `0x4303f20` 309 B, `0x420e860` 561 B, `0x420e760`
252 B, `0x3ce39d0` 1,294 B. Rodata: `0x458eb0` = 2.0, `0x4593e8` = 10.0, `0x5ed748` an f64 table
10^0, 10^1, ... (read through 10^24).

The arm keeps exchange `+0x88` in `[rsp+0x78]` (`0x2c52d87`) and `&exchange[+0x80]` in
`[rsp+0xe0]` (`0x2c52e01`). `0x420e860` reads that as a struct whose dword `+0` must be 1, word
`+8` a token and `+0x10` SpotMeta: exchange `+0x80`/`+0x88` is an Option tag and a token
(`native` below; which token it holds on a live chain is not established). The arm's entry test
of the byte at `+0x80` (`0x10a`, `TAG_ARM_FLAG_UNSET`) is that tag.

The path (`0x2c5315d`..):

1. `0x3c47ae0(SpotMeta, native, quote)`: the first pair listed for native (row `+0x58`/`+0x60`)
   whose quote (pair `+8`) is the new quote token; only the quote is compared. Found: step 5.
2. `0x3c49df0(SpotMeta, native)`: the first listed pair quoted in token 0.
   `0x2cac7d0(found, pair, exchange)`: if found, the spot price (slot `0x64e4e90`) of that pair,
   u64 -> f64, over `10^(wei decimals of the pair's quote - sz decimals of its base)` (the price
   is asked before the bounds checks; negative digits panic at `l1/src/spot_meta.rs:1055:9`);
   else 2.0.
3. `0x4303f20(out, f64)`: a 16-byte decimal through `0x5c43c60` with both flags 1 (the
   `node115-f64-decimal` projection), tag `0x1a2`; not finite or too large: tag `0xb0`.
4. `0x2c53850(out, exchange, &[0; 20], &(native, quote), &px)`; `0x2cac8c0` copies its 0x70-byte
   answer (for tag `0x152` it first forces the LazyLock `0x64f01d8`). Any tag but `0x1a2` is the
   arm's answer; `0x1a2` goes to step 5.
5. `0x420e860(out, exchange + 0x4038, &exchange[+0x80], quote)`: native's USDC pair `a` and its
   pair `b` quoted in the new quote token (both scans from the start of the list; 590:25 past
   the pairs), then the reserve accumulators (exchange `+0x4038`, the deque/B-tree map of
   checkpoint slot 36, 72-byte values) at `a`. Any miss: the arm answers `0x1a2`. Else
   `Some(b, v[+0x38] / 100, v[+0x10], v[+0x40])`.
6. `0x420e760(out, b, SpotMeta, x, f1, f2)`: `q = x > u64::MAX / 10000 ? x : x * 100`, then
   `q / 100 * 100`; above `u64::MAX / 100 - 1` it answers None (not reachable from this caller).
   The new value: `+0x00`, `+0x08`, `+0x18` zero, `+0x10` = `maxsd(10.0, f1)` (NaN kept),
   `+0x20` dword 0 (time absent), `+0x30` = `b`, `+0x38` = q, `+0x40` = f2.
7. `0x3ce39d0(out, exchange + 0x4038, b, &value)`: insert under `b`, replacing a value there.
   A B-tree map with fewer than 32 entries is rebuilt as the deque form first (`0x3ce3a07`:
   `len < 0x20`). The arm answers `0x1a2`.

## Method

[emulate.py](emulate.py) imports the arm packet's emulator (its state layout, stubs and the
`base_U` state, in which quote tokens AQ 2, DQ 5, NQ 12 and LQ 13 pass the arm's checks), removes
its stop at `0x2c5315d`, adds the callees above (run from #115 bytes) and stubs `0x2c53850` at its
ABI boundary: the row records native, quote, the 16 px bytes and the 20-byte argument; the stub
answers the mode's tag. Mode `add` also appends the pair (native, quote) to SpotMeta's pairs and
to native's listed pairs, a stand-in for a registration (what `0x2c53850` writes is not
established). The LazyLock state `0x64f01d8` is served as 0 (std futex Once COMPLETE), so
`Once::call` is not entered. The quote's USDC pair answers the quote's scale (price 1); every
other pair answers the case's base price.

Operations ([cases.tsv](cases.tsv)): natives 1 PURR (USDC pair 0), 3 BQ (pair 2 quoted in DQ,
USDC pair 3), 4 CQ (a DQ pair, no USDC pair), 6 EQ (no pairs), 2 AQ (itself a quote token),
7 FQ (listed 99, past the pairs), 8 GQ (sz decimals 9), 999 (past the rows); quotes 2, 5, 12, 13;
registration answers `add`, `ok`, `0x152`, `0x11a`; reserve accumulators
([reserves.tsv](reserves.tsv)) empty, keys 0..3 with quantity 123456789 / 99 / u64::MAX, value
`+0x10` 12.5 or NaN, the same as a one-leaf B-tree, and 32 entries as a two-level B-tree; base
price 123456789, plus 0 and u64::MAX with `add`: 8 x 4 x 4 x 8 + 8 x 4 x 2 = 1,088 rows.
`reserves_after` gives the form, the entry count and the entries new or changed.

## Observations (emulated #115 bytes)

[summary.json](summary.json): 392 answer `0x1a2`, 144 `0x152` and 144 `0x11a` (the stub's
answers returned), 136 panics each at `119:33`, `590:25`, `1055:9`. Registration calls: 180
`add`, 144 `ok`, 144 each refused; 129 rows write a reserve value (114 deque, 15 tree; the other
B-tree rows below 32 entries come back as the deque form). Examples: PURR / AQ registers
`1/2` at decimal `1.23456789` (scale 8, coefficient 123456789) and stores at the new pair 13
`0/0/10.0/0/none/13/123456700/0.25` from pair 0; BQ / DQ registers nothing and replaces pair 2
with a value from pair 3; CQ registers at 2.0 and writes nothing; quantity 99 -> 0,
u64::MAX -> 184467440737095500.

## Comparison with hl-node

`src/hl-node/src/quote_tokens.rs` gains `listed_pair` (`0x3c47ae0`/`0x3c49df0`), `native_pair`
(steps 1-3, `PairRegistration` with the px from `node115_assets::f64_decimal`), `copy_reserve`
(steps 5-7) and `ReserveAccumulator` (fields named by offset). The test
`post_enable_runs_as_0x2c5315d` runs all 1,088 rows, composing the two with the stub's answer
(and, for `add`, the same appended pair), and compares the registration call (native, quote,
decimal words, 20 zero bytes), the pairs whose price was asked, the outcome tag or panic and the
reserve map after (count and changed entries; the deque/B-tree form is storage, not compared).

## Controls

`emulate.py --self-test` re-derives cases.tsv and applies 8 target byte patches, each changing
rows: `0x3c47ae0`'s answer inverted (`0x2c53172`, 816), the `0x420e860` Some test (`0x2c531a3`,
392), the `0x420e760` test (`0x2c531de`, 129), the registration tag test (`0x2c53396`, 612), the
copy tag test (`0x2c533fe`, 387), `maxsd` -> `minsd` (`0x420e7bb`, 114), `/ 100` shift 2 -> 3
(`0x420ea10`, 114), the USDC test compared with 1 (`0x420e8d1`, 129). [mutations.sh](mutations.sh)
applies 10 mutations to the hl-node functions; each fails the test ([offline.log](offline.log)).

## Reproduce

```sh
P=research/work-items/RE-004-i3908-quote-token-post-enable
python3 $P/verify.py
bash $P/mutations.sh
python3 -m unittest tests.test_assets_quote_token_post_enable_115 -v
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib quote_tokens
(cd $P && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the outputs. Python 3.12.3, rustc 1.95.0.

## Limits and next step

`0x2c53850` (register the pair native/quote at px) is a stub; the `add` mode's appended pair is
an assumption used only to reach step 5 after a registration. hl-node keeps no reserve
accumulators at runtime (only the checkpoint reader `checkpoint_root/reserve_accumulators.rs`),
so blocks do not reach `copy_reserve` yet. Not exercised: `0xb0` (no finite price here exceeds
the decimal range), a 10^d past 10^24, the override caller. Side note:
`node115_assets::SpotMeta::spot_for_token_and_quote` (doc `0x3c47ae0`) searches the whole
universe for base and quote, while `0x3c47ae0` walks the token's listed pairs and compares only
the quote; they agree when the listed pairs are exactly the token's pairs. Next: `0x2c53850`'s
own checks and writes (it calls `0x2c4e2c0`, `0x3bfa910`, slots `0x64e7cf0`, `0x64e6468`,
`0x64e6050`, `0x64e5af8`, `0x64e5050`, `0x64e6ad0`), with the arm's stub replaced by it.
