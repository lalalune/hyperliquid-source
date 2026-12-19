# RE-004 #3908: what writes quote_token_to_status, run from #115 bytes

- Component ID: `assets` (issue #3908; the quote tokens that pay spotSend's new-account fee,
  [RE-004-i3908-spot-send-fee-paid](../RE-004-i3908-spot-send-fee-paid/README.md))
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: packet written on origin/main `62695bb74d`
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  new `quote_tokens` module; the spotDeploy routing (below) is observation from static bytes
- Scope included: the two writers of `quote_token_to_status` (SpotMeta `+0x2e8`, exchange
  `+0x378`) and of the first-enabled map (SpotMeta `+0x2c8`): `0x3c497c0` (FDE `..0x3c49dee`)
  and `0x2c53550` (FDE `..0x2c5384a`) up to its cancel loop, with everything they call
- Excluded: the checks of spotDeploy's enable arm `0x2c52d30` before it calls `0x3c497c0`
  (deployer, "can deploy at most one quote token", the USDC pair's book and its price near 1,
  the override caller `0x28cd7a0`); the order cancellation of `0x2c53550` (`0x2c536f0`..); byte identity
  (already compared in [RE-004-quote-enable-115](../RE-004-quote-enable-115/README.md) and
  [RE-004-quote-install-115](../RE-004-quote-install-115/README.md)); the meaning of the 12-byte
  value. No gate change.

## Where the writers are called (static bytes)

- spotDeploy's handler `0x2948700` (FDE `..0x29491c7`) jumps on the variant through the table
  at `0x5fe5f4`. Inferred: its arms follow the serde variant order of `SpotDeploy` (name array
  `0x643f048`; arm 12 passes a token, an address and a byte as `freezeUser` has, and the texts
  below fit arms 14 and 15): arm 14 (`enableQuoteToken`, `0x2948982`) calls `0x2c52d30(out, exchange,
  context, token at action +8, r8d = 0)`; arm 15 (`disableQuoteToken`, `0x2948b9a`) calls
  `0x2c53550(out, exchange, token)`. `0x2c52d30` is also called from `0x28cf50e` with `r8d = 1`.
- `0x2c52d30` (FDE `..0x2c53543`) refuses with `0xee` and the texts at `0x60e4ab` ("quote token
  must have USDC pair"), `0x60e489` ("can deploy at most one quote token"), `0x60e46a` ("quote
  token has empty book side") and `0x458280` ("quote token price too far from 1"), then calls
  `0x3c497c0` through slot `0x64e7cc8` (at `0x2c5314b`) with `rsi` = exchange `+0x90` (SpotMeta),
  `rcx` = a copy of exchange `+0x60` (8 bytes) and `+0x68` (4 bytes), and its `r8b`.
- Twins: `0x55c3680` and `0x55c3ea0` (both 2,067 B like `0x2c52d30`) reach `0x3c497c0` at
  `0x55c3a9b` and `0x55c42bb`.

## Method

[emulate.py](emulate.py) runs both writers with `tools/x86_115.py`. All code they reach runs from
#115 bytes: the closure of direct calls and of function-pointer slots from the entries (the map
entry `0x3cd8900`, ring searches `0x4556d70`/`0x4551b00`, ring/tree conversions `0x387ca60`,
`0x3dad670`, `0x3935f50`, `0x3580d60`, `0x3654a70`, the vacant insert `0x3f19b30`/`0x454c060`,
the ring growth `0x45612c0`/`0x4575680`, the pair collect `0x235feb0`, ...). Python serves only
the jemalloc slots (`0x64df480`/`0x64df590` alloc with the size in `rdi`, `0x64df588`/`0x64df580`
realloc with the old pointer in `rdi` and new size in `rsi`, `0x64df4a0` free), `memcpy`/`memmove`
and the panic entries (`0x64df620`, `0x64df830`, ...), whose Location records are decoded.

States ([states.tsv](states.tsv)): ten token rows (wei decimals at row `+0x49`, the listed pairs at
row `+0x58`/`+0x60`, deployer trading fee share at row `+0x118`) and eight pairs (32-byte rows at
SpotMeta `+0x8`, quote at `+8`): a USDC pair, an AQ-quoted pair before a USDC pair, only an AQ
pair, a fee share, no pair, a listed index past the pairs before and after a USDC pair, wei
decimals 6. Six status maps (empty, enabled, disabled, mixed, two disabled, 64 rows) in deque and
one-leaf B-tree form, four first-enabled maps (empty, one, two, 64 rows). 46 states x 31
operations (enable of tokens 0..10 and 2^63, with and without the override; disable of 0, 1, 2,
3, 5, 8, 10, 100) = 1,426 rows ([cases.tsv](cases.tsv)). Both maps are read back in any form,
including multi-level trees.

## Observations (emulated #115 bytes)

Enable, `0x3c497c0(out, SpotMeta, token, &value, override)`:

1. A token past the rows (`+0x28`) panics at `l1/src/spot_meta.rs:119:33` (`0x3c49d70`).
2. Wei decimals other than 8: `0x101` (`0x3c49877`).
3. The listed pairs are tried in order until one is quoted in USDC (pair `+8 == 0`); none:
   `0x101`. A listed index past the pairs panics (`spot_meta.rs:590:25`) only when reached (GQ,
   with a USDC pair first, is accepted).
4. A nonzero deployer trading fee share: `0xee` "quote token deployer trading fee is not zero".
5. A present nonzero status without the override: `0xee` "quote token not allowed".
6. Otherwise `0x3cd8900(+0x2e8, token, 0)` sets status 0 (overwriting 1), and the 12-byte value
   goes into `+0x2c8` only if the token has none there: the first value is kept on re-enable.
7. Map forms: a tree under 32 rows is rewritten as a ring before the write; a ring of 64 rows
   that misses becomes a tree (65 rows, height 1). The tree builder's dedup iterator
   `0x3654a70` treats a value whose first 8 bytes are zero as the end of input (an `Option`
   niche), so those 8 bytes of the 12-byte value are a nonzero field.

Disable, `0x2c53550(out, exchange, token)`:

8. Token 0: `0x101` (`0x2c53601`).
9. Absent, or status exactly 1: `0xee` "quote token is not currently enabled" (`0x2c537ce`).
10. Otherwise status 1 is written (`0x2c5367f`), then `0x235feb0` collects the pairs whose quote
    is the token; with none it returns `0x1a2`, else the run stops at the cancel loop
    `0x2c536f0` and reports them (disabling AQ names pairs 2 and 4). The first-enabled map is
    not touched.

Outcomes (summary.json): enable 252 `0x1a2`, 460 `0x101`, 92 fee share, 24 not allowed,
230 panics; disable 20 `0x1a2`, 9 stops at the cancel loop, 46 `0x101`, 293 not enabled.

## Comparison with hl-node

New `src/hl-node/src/quote_tokens.rs`: `QuoteTokenState { status, first_enabled }` with
`enable` (items 1-6) and `disable` (items 8-10, returning the pairs to cancel; hl-node has no
spot books). The test `quote_token_status_is_written_as_0x3c497c0_and_0x2c53550` runs all 1,426
rows and compares the tag and text, the panics, both maps after the write and the pair list.

hl-node now stores the state: `Ledgers::quote_tokens: Option<QuoteTokenState>` is a new
trailing checkpoint section (`None` encodes to nothing, so older checkpoints keep their bytes;
`only_the_canonical_bytes_decode` covers the new prefix). `NodeEngine` gains
`set_quote_tokens`, `quote_tokens`, `enable_quote_token` and `disable_quote_token`, and the
`spotSend` block action passes the known `status` to `spot_send::send`, so the fee of
[RE-004-i3908-spot-send-fee-paid](../RE-004-i3908-spot-send-fee-paid/README.md) is live: in
`tests/class_transfer.rs` a send to a new account refuses the block while the map is unknown,
answers `0x105` with a known empty map, and with USDC at status 0 moves 1 USDC and charges 1
USDC; enable/disable through the engine survive a restart. Sub-account spot transfers still pass
`None` (the caller cannot tell whose mark a paid fee clears).

## Controls

`emulate.py --self-test` re-derives cases.tsv and applies 9 target byte patches; each changes
rows: wei compared with 7 (`0x3c497f6`, 460 rows), pair quote compared with 1 (`0x3c4984f`,
368), fee share compared with 1 (`0x3c4985a`, 368), override ignored (`0x3c4996b`, 48), status
test inverted (`0x3c49970`, 49), status 1 written by enable (`0x3c499a8`, 252), disable's token-0
test inverted (`0x2c5356d`, 368), disable compares with 0 (`0x2c53661`, 61), disable writes 2
(`0x2c5367b`, 29). [mutations.sh](mutations.sh) applies 7 mutations to hl-node's
`quote_tokens.rs` (wei 6, any listed pair, override ignored, first value overwritten, fee share
unchecked, disable refusing only an absent token, the wrong pairs named); each fails the test
([offline.log](offline.log)).

## Reproduce

```sh
P=research/work-items/RE-004-i3908-quote-token-status
python3 $P/verify.py
bash $P/mutations.sh
python3 -m unittest tests.test_assets_quote_token_status_115 -v
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib quote_tokens
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --test class_transfer
(cd $P && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the outputs. Python 3.12.3, rustc 1.95.0.

## Limits and next step

hl-node does not decode spotDeploy, so neither writer is reached from a block yet; the engine
methods take the pair listing and fee share that hl-node does not keep. Next: run `0x2c52d30`
(the enable arm's own checks: deployer, one quote token per deployer, the USDC pair's book and
price) from #115 bytes, and identify `0x28cd7a0`, the caller that passes the override.
