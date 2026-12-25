# RE-015 #3921: which node #115 state fills webData2 and webData3

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted runs and the instructions in `web_data2.txt`; field
  names are inferred from the reply keys.
- Scope included: the user-state reader `0x2b807f0`, the webData3 closure `0x2a391b0`, the webData2
  reader `0x2b7d0a0`, and the service arm that hands its result to the reply writer.
- Scope excluded: users with TWAPs, spot escrows, account class 3 with holdings, vaults with positions
  or loans, and the merge of child vaults into a parent vault. The collector of open orders `0x2c6f300`
  is replaced, so its own order and its reading of the books are not shown here.

The reply writers are in
[RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md). This packet covers
what comes before them.

## Reproduce

    python3 -B research/work-items/RE-015-i3921-web-data-state-115/verify.py
    python3 -B research/work-items/RE-015-i3921-web-data-state-115/web_data2.py
    python3 -B research/work-items/RE-015-i3921-web-data-state-115/holdings.py
    python3 -B research/work-items/RE-015-i3921-web-data-state-115/vaults.py
    python3 -B research/work-items/RE-015-i3921-web-data-state-115/replaced_user.py
    cargo test --offline --locked --manifest-path src/info-api/Cargo.toml --test web_data_state_115
    cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib web_data

The scripts need capstone and the pinned ELF and never run the target natively.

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
  Run without a filled cell, it reaches the system call 318 (`getrandom`) at `0x17719a4`. Inference: the
  address is random and nobody holds it, so these users have no rows.
  `0x2b7d0a0` and `0x2b80e80` replace the same two users: see *Replaced users*.

`vectors.tsv` has 64 runs. In two of them the closure `0x2a391b0` runs whole, with one and three DEXes
that have no vaults and no markets: one `perpDexStates` row per DEX.

## Replaced users

`replaced_user.tsv` has 12 replies of the whole functions `0x2b7d0a0` and `0x2a391b0`. One user holds
cash, a position, a spot balance, an open order, a vault with a deposit, an agent and a ledger value.

- If the zero user or the user at `0x7c93a9` holds all this and asks, the reply is that of a user without
  rows. If the user of the lazy cell holds it, the same two get it. Only `user` names the user of the request.
- `webData2` replaces the user at `0x2b7d0ec`..`0x2b7d154` for every lookup, the limit of orders included.
  With the two jumps there disabled, the zero user sees its own position (control).
- Five functions read the cell: `0x2b7d0a0`, `0x2b807f0`, `0x2b80e80`, and `0x2b7ca30` and `0x2ed5b30` of
  `activeAssetData`. The binary has one copy of the address `0x7c93a9`. So no other request replaces a user
  this way.

`hl-node` does the same for `webData2` and `webData3`, with a random user per process.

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

## Positions and spot balances (`holdings.py`)

`holdings.jsonl` has 64 states with 135 positions and 89 spot balances, and the whole `webData2` body of
#115 for each: 14 written by hand, 48 drawn with a fixed seed, and one of each
replaced user, whose holdings do not show.

- `0x2b91f90` makes `clearinghouseState`. It is the function of the request of that name. It calls
  `0x3beb980` three times (with and without isolated positions, and for maintenance), `0x446bdd0` for
  `withdrawable`, `0x2c7fd80` for the rows and `0x2f063f0` for `liquidationPx`. A row of size 0 is
  skipped.
- An account is a ring of 0x48-byte positions at `+0`, with the cash at `+0x48`. A position holds the
  asset, the isolated flag and leverage, the isolated balance, the size, three funding sums, the entry
  value and the margin table.
- `0x296a390` (`0x2b7e760`, mode 1) makes `spotState` from the map at exchange `+0x3f0`. The key is left
  out when there is no balance.
- `0x2b7daf3` calls `0x2c6f300`, the collector of `openOrders` and `frontendOpenOrders`, without a limit.
  It sorts the latest order first, and `0x231d880` then keeps the first N. For the all-ones user it
  stops at 100 orders before it sorts them (`0x2c6f37e`), so their choice depends on the books.
- The function reads the first DEX only. All 64 replies are the same with two more DEX rows that are
  filled with `0xe7` bytes.

## Vaults (`vaults.py`)

`0x2b80e80` makes `leadingVaults` and `totalVaultEquity` for both replies. `vaults.jsonl` has 43 states
with 129 vaults, two of them of the replaced users, and both bodies of #115 for each. The two lookups by address `0x4716be0` and
`0x4716cc0` are replaced; their table and key are checked.

- `leadingVaults` has the vaults of this leader that are not closed, by address.
- `totalVaultEquity` adds, over all vaults and also the closed ones, the value that `0x44ab020` gives
  the user, as `userVaultEquities` does. Each value is multiplied by the price of the collateral token
  (`+0x4e0` of the first DEX), truncated to millionths of a USD, cut to `i64::MAX / 100`, and 0 if
  negative. The sum saturates.
- A value above `u64::MAX / 100` is added without the price and without the cut (`0x2b81281`).
- Only the first DEX has vaults. The second row of `webData3` has `"totalVaultEquity":"0.0"`.

## Rust result

`src/info-api/src/response/web_data.rs`: `WebUserTables::user_state`, `WebData2Reply::new` and
`web_data2_open_order_limit`. `src/info-api/tests/web_data_state_115.rs` compares 64 and 19 bodies and
the 19 order limits. The tests in `src/hl-node/src/http_server/web_data.rs` build the ledgers of `hl-node`
from `holdings.jsonl` and `vaults.jsonl` and compare its replies. A state with other margin tables than the
built-in ones is compared without `meta`, which `hl-node` does not serve for them.

## What hl-node answers

`hl-node` counts `cumLedger` since [RE-015-i3921-cum-ledger-writers-115](../RE-015-i3921-cum-ledger-writers-115/README.md),
which lists its writers, and `src/hl-node/src/http_server/web_data.rs` makes both replies. These still get
500: `webData2` while there is a TWAP, the all-ones user with more than 100 orders, a
depositor of a vault with positions, child vaults or loans, and `webData2` without a user.

## Controls

`verify.py` rejects four changed instructions, `web_data2.py` three, `holdings.py` five and `vaults.py` four. The harness reused from
`RE-015-i3921-dex-refusal-115` stubs the meta builder `0x2f18a60`, the clearinghouse reader
`0x2b91f90` and `0x4716880`; the scripts remove these stubs, and `web_data2.py` requires that the first
two were reached.
