# RE-015 #3921: which node #115 state fills webData2 and webData3

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted runs and the instructions in `web_data2.txt`; field
  names are inferred from the reply keys.
- Scope included: the user-state reader `0x2b807f0`, the webData3 closure `0x2a391b0`, the webData2
  reader `0x2b7d0a0`, and the service arm that hands its result to the reply writer.
- Scope excluded: users with positions, orders, TWAPs, spot balances or vault deposits, and the
  merge of child vaults into a parent vault. The states here have none of these rows.

The reply writers are in
[RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md). This packet covers
what comes before them.

## Reproduce

    python3 -B research/work-items/RE-015-i3921-web-data-state-115/verify.py
    python3 -B research/work-items/RE-015-i3921-web-data-state-115/web_data2.py
    cargo test --offline --locked --manifest-path src/info-api/Cargo.toml --test web_data_state_115

Both scripts need capstone and the pinned ELF and never run the target natively.

## User fields (`0x2b807f0`)

The webData3 closure calls it at `0x2a3931c` and `0x2a397d8`, the webData2 reader at `0x2b7d19c`.
There is no other direct call.

| Reply field | Exchange state |
| --- | --- |
| `agentAddress`, `agentValidUntil` | map `+0x4660`: expiry time at row `+0` (date word 0 means none), address at `+0xc` |
| `cumLedger` | user row in the map at `+0x14d8`, `i64` at `+0x10`, divided by 100.0 (`0x459498`); 0 without a row |
| `serverTime` | `+0x60` |
| `isVault` | the user is a key of the vault map `+0x1588` |
| `optOutOfSpotDusting` | the user is in the set `+0x648` |
| `dexAbstractionEnabled`, `abstraction` | user row byte `+0x3c` and the flags `+0x7b8`, `+0x7b9` |

- Both times are Unix milliseconds. A time before 1970 gives 0.
- The zero user and the user `0x4faec93ff98ab58bacb93dda550bcb8294e590ee` (`0x7c93a9`) are looked up as
  the user of the lazy cell `0x64fda20`, but the reply names the user of the request. The
  constructor of the cell, `0x4230ba0`, draws 20 bytes one by one
  ([RE-001-node115-primitive-hash-sample](../RE-001-node115-primitive-hash-sample/README.md)).
  Inference: the address is random, so these users have no rows.

`vectors.tsv` has 64 runs. In two of them the closure `0x2a391b0` runs whole, with one and three DEXes
that have no vaults and no markets: one `perpDexStates` row per DEX.

## webData2 (`0x2b7d0a0`)

`web_data2.tsv` has 19 runs of the whole function on one DEX. The clearinghouse, meta, spot, vault and
capped-market readers run from #115 bytes. Only `0x231d880`, which collects the first N open orders, is
replaced by a recorder of N.
In the four runs named `balance` the user has an account with that balance in millionths of a USD. There
the lookup `0x4716be0` returns the account, and `0x2b91f90` (called at `0x2b7e257`) and `0x446bdd0` read it.

- **`/info` never returns asset contexts.** The reader stores `assetCtxs` (`+0x198`) and `spotAssetCtxs`
  (`+0x1b0`) as empty vectors on its only path to the end. It does so with two markets as well. The
  service calls the boxed future (`0x2973fca`) and passes the returned pointer to the reply writer
  (`0x2973fcd`..`0x2973ff6`) without touching the value. The body has `"assetCtxs":[]` and no
  `spotAssetCtxs`. So the reply needs no day volumes and no previous day prices.
- **Open orders** are cut at 2000. The limit is 100 for a vault with child vaults, for the eight users
  that `0x421a520` compares, and for the all-ones user.
- `clearinghouseState.time` equals `serverTime` in every run.

## Rust result

`src/info-api/src/response/web_data.rs`: `WebUserTables::user_state`, `WebData2Reply::new` and
`web_data2_open_order_limit`. `src/info-api/tests/web_data_state_115.rs` compares 64 and 19 bodies and
the 19 order limits.

## What hl-node answers

`hl-node` counts `cumLedger` since [RE-015-i3921-cum-ledger-writers-115](../RE-015-i3921-cum-ledger-writers-115/README.md),
which lists its writers, and `src/hl-node/src/http_server/web_data.rs` makes both replies. A user outside the
scope of this packet still gets 500, and so does `webData2` without a user.

## Controls

`verify.py` rejects four changed instructions and `web_data2.py` three. The harness reused from
`RE-015-i3921-dex-refusal-115` stubs the meta builder `0x2f18a60`, the clearinghouse reader
`0x2b91f90` and `0x4716880`; both scripts remove these stubs, and `web_data2.py` requires that the first
two were reached.
