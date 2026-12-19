# RE-006 / i084 — node #115 `Book::insert_order` direct fixtures (`0x5901dd0`)

## Input gate recovered

The pinned `artifacts/node/115/hl-node` LFS object was recovered read-only via
the GitHub LFS batch endpoint and stored outside the git tree at
`../hl-node` (`/opt/cairn-fleet/workspace/proj_002/i084/evidence/hl-node`).

- size: **105,896,032 bytes**
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- in-tree `artifacts/node/115/hl-node` remains the 134-byte pointer,
  SHA-256 `ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`

Only the recovered ELF bytes are interpreted offline by `tools/x86_115.py`;
the target binary is never executed natively. LFS batch response:
`../lfs-batch.json`.

## Direct-call ABI established

FDE `0x5901dd0..0x5905ce9` (16,153 bytes, SHA-256
`69712a6423044cdfd8b9a5ddf17ffa1a7c6346381471234df8aa587d04e4b2c6`) is
called directly with:

- `rdi` = 0x400-byte reply/sret slot, `rsi` = scratch pointer, `rdx` = frozen
  `0xe0`-byte request buffer, `rcx`/`r8` = two priority dwords, `r9` = exchange
  object, stack arg 7 = journal `Vec` (24 bytes).
- In the frozen request: `+0x08` lots, `+0x48` market flag (TIF 3/4), `+0x58`
  signed-key marker, `+0x60` limit price, `+0x68` owner prefix (16 bytes),
  `+0x98` fixed `25000` value in this exchange build, `+0xa0` reduce-only,
  `+0xa1` client-id-present, `+0xa2..0xb1` client id, `+0xb2` side, `+0xc8`
  20-byte owner, `+0xdc` TIF byte (0 ALO, 1 IOC, 2 GTC, 3 FrontendMarket,
  4 LiquidationMarket).
- Prologue decoded from entry: 6 pushes then `sub rsp,0xe98`; return address at
  caller site `0x58fcdce` is `0x58fcdd3`.

`fixtures.json` freezes every request buffer byte and its SHA-256.
`run.py --save` generated the records; plain `run.py` recomputes and checks
exact drift (replies, fills, journal events, state, mutations).

## Bounded fixtures run (10/10)

| ID | boundary | direct reply / fills / target tags |
|---|---|---|
| F01_gtc_bid_empty_rest | GTC bid rests on empty book | ok order 100, status 1; 0 fills; `[2]` |
| F02_gtc_ask_empty_rest | GTC ask rests on empty book | ok order 100, status 1; 0 fills; `[2]` |
| F03_alo_noncross_bid_rest | ALO non-crossing | ok order 101, status 1; 0 fills; `[2]` |
| F04_alo_cross_bid_reject | ALO crossing | error 6 + BBO (`0000000000000000` `4014000000000000`); no events |
| F05_ioc_noncross_bid_reject | IOC non-crossing | error 8; no events |
| F06_frontend_market_partial | TIF 3 crossing, partial | ok order 101; fill 400; tags `[2,2,3,3]`; remainder does not rest |
| F07_liquidation_market_full | TIF 4 crossing, full | ok order 101; fill 500; tags `[2,2,3,3]` |
| F08_gtc_partial_fill_rest | GTC partial fill | ok order 101; fill 400; 600 rests as bid; tags `[2,2,3,2]` |
| F09_gtc_full_fill_price_improvement | GTC full fill at maker price | ok order 101; 500 @ 49990; tags `[2,2,3,3]` |
| F10_gtc_sweep_two_levels_rest | GTC sweeps two asks, remainder rests | ok order 102; fills 300@50000 + 300@50010; 400 rests @50010; tags include `[2,2,2,3,2,3,2]` |

Direct-vs-pinned-caller (`0x58fc770` at `0x58fcdce`) equivalence passed for
every final transition: reply, fills, remaining book-local state, and
target-emitted event/tag prefix match. On rejected returns only, the caller
post-return advances exchange next-order-id `S+0x38` by one; the direct target
leaves it unchanged. The caller also appends post-return response records
(order/end/open/fill wrappers) not emitted by `0x5901dd0`.

## Mutation controls

- 3 named inversions all differ: `0x59025cb` (ALO crossing gate, F04),
  `0x59025bb` (immediate-TIF crossing gate, F05), `0x590265d` (price cap
  `10^15`, F01).
- Sweep of all **99** conditional jumps in the `0x5901dd0` FDE executed by the
  10 fixture sequences, inverted one at a time and probed only on fixtures
  that reached each address: **34 differ, 38 stop, 27 unchanged**, 264 probe
  runs. Per-address results are in `records.json`.

## Explicit run / not-run and authorization boundaries

- **Run:** direct `0x5901dd0` only with scaffolding stubs from the existing
  RE-006 interpreter replay; all 10 fixed fixtures; caller-equivalence control;
  read-only LFS download and SHA-256 verification.
- **Not run:** native execution; the absent digest-bound i004 plan's original
  10 fixture IDs (`HYPERLIQUID-RESEARCH-PLAN-i004.md` and the Mac-local
  `RE-006-node115-book-insert-order-direct-115` directory are not present on
  this host — F01–F10 are reconstructed here and are **not** claimed as those
  plan IDs); other insert call sites/copies (`0x58f3542`, `0x58f4ff2`,
  `0x58f57d2`, `0x23ebea0`, `0x5909b30`); cancellation; RE-003 and RE-008
  claims; unrelated risk/pre-trade boundaries.
- **Authorization:** GitHub access remained read-only; no PRs, issues,
  comments, reviews, approvals, merges, deployments or money movement. Local
  writes are limited to this i084 evidence directory. RE-006 remains distinct
  from RE-003/RE-008.
