# RE-015 #3921: info-api subAccounts, subAccounts2, clearinghouseState and spotClearinghouseState replies against node #115

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `5de5e7f0fb`. No reference source for the node code.
- Claim status: observation for the reply bytes (re-derived from #115 by the two replays named
  below) and for the info-api comparison; the field names of the nested values are those the
  node writes.
- Scope included: the info-api writers `sub_accounts_json`, `sub_accounts2_json`, the new
  `clearinghouse_state_json` and `SpotStateReply::to_json`, and the handler arms for request
  types `subAccounts`, `subAccounts2`, `clearinghouseState` and `spotClearinghouseState`,
  compared with 12 replies of selector `0x2f00c30` arms 19 and 20 (14 rows) and with their
  15 nested arm-8 (clearinghouseState) and 14 nested arm-9 (spot) values.
- Scope excluded: the state queries that produce the rows (`0x297acc0`, `0x2a35de0`,
  `0x2cfa630`, `0x2cfa800`), the info-api handler's DEX selection for `subAccounts` (the node
  refuses an unknown DEX before reading rows; the info-api handler only checks the field
  type), positions inside the nested clearinghouseState (none in the vectors), the f64 text of
  the amounts (the inputs are the node's own decimal strings), and every progress gate. No
  byte window is registered.

## Why

`RE-012-i11361-sub-accounts` (merged in #12115) found that the info-api writer
`sub_accounts_json` does not match the #115 arm-19 replies and left it to #3921. The same
writer shape was used for `subAccounts2`.

## Reproduce

From the repository root, Python 3.12, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-sub-account-replies-115
python3 "$p/verify.py"      # re-runs both replays from #115, then the info-api test
bash "$p/controls.sh"       # five source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` re-runs `RE-012-i11361-sub-accounts/replay.py` and
`RE-012-i11361-sub-accounts2/replay.py`. Both execute the reply selector `0x2f00c30` and
everything below it from the pinned ELF through `tools/x86_115.py` (the ELF is read as data,
never executed; only jemalloc and libc `mem*` are served). It requires each replay's output to
equal its `observations.txt`, and the regenerated `vectors.tsv` and `rows.tsv` to equal the
SHA-256 pinned in that packet's `MANIFEST.sha256`:

| file | sha256 |
| --- | --- |
| `RE-012-i11361-sub-accounts/vectors.tsv` | `d1a333b5ddbf427969834fc32bbf2a0568fd3fb06f4715c5a3e4191931cbfb59` |
| `RE-012-i11361-sub-accounts/rows.tsv` | `c86193aca74556bb5a1c2a612f715f3b127fd7c0d0eb1f0c89de0830bdacf558` |
| `RE-012-i11361-sub-accounts2/vectors.tsv` | `0ac2be46e415e49dd59524b76b4fcdcd203f312b757cc34ccc0df64e9ab54f53` |
| `RE-012-i11361-sub-accounts2/rows.tsv` | `fdac1d98f5cb1dfb6a867b494b6f732b8832f766849946b6477fb8027dc23b11` |

Then it runs `src/info-api/tests/sub_accounts_115.rs`. Output is in `offline.log`.

## Evidence

From the two source packets (re-derived above; addresses are static VAs):

- Arm 19 row writer `0x2f135d0`: `name`, `subAccountUser`, `master`, `clearinghouseState`
  through `0x2ec96e0` -> `0x2f13fb0` (the writer of arm 8, `0x2efa180` calls the same
  function at `0x2efa1d1`), `spotState` through `0x2f16000` -> `0x2ebd2c0` -> `0x2f0eb30`
  (arm 9's writer).
- Arm 20 row writer `0x2f13750`: the same three heads, `dexToClearinghouseState` as
  `[dex, clearinghouseState]` pairs (`0x2ec1920` -> `0x2eaefc0`, value through `0x2f13fb0`),
  `spotState` as arm 19, then `abstraction` through `0x2f15ec0` only when the byte at +0x108 is
  not 0 (`0x2f13851`); names from the table `0x641f40` of `0x2ede720`.
- The arm-8 value is `{"marginSummary":{accountValue,totalNtlPos,totalRawUsd,totalMarginUsed},
  "crossMarginSummary":{same four},"crossMaintenanceMarginUsed","withdrawable","assetPositions",
  "time"}` in that order; the arm-9 value is `{["portfolioMarginEnabled":true,]"balances":[{coin,
  token,total,hold,entryNtl}...][,"portfolioMarginRatio"]}`.

### Finding: the info-api writers could not produce these replies

The info-api `SubAccountEntry` held a `PerpClearinghouseSummary` (three margin fields,
`withdrawable`, `time`) and `Vec<SpotBalanceSummary>` (no `entryNtl`), and its writer:

1. wrote no `totalMarginUsed`, no `crossMarginSummary` and no `crossMaintenanceMarginUsed`;
2. wrote `time` before `assetPositions` (the node writes `assetPositions` then `time`);
3. wrote balances without `entryNtl` and could not write `portfolioMarginEnabled` or
   `portfolioMarginRatio`;
4. (`subAccounts2`) wrote `abstraction` as an arbitrary string, also for the default, which
   the node omits.

Corrected in `src/info-api/src/response/extended.rs` and `spot.rs`:

- `MarginSummaryReply` and `ClearinghouseStateReply` hold the arm-8 fields;
  `clearinghouse_state_json` writes them in the node's order, with positions through the
  existing `asset_positions_json` (`0x2ec8ab0` path).
- `SpotStateReply` (owned) writes through the existing `write_spot_state`, the arm-9 writer
  model already used by hl-node.
- `SubAccountEntry` and `SubAccount2Entry` nest those types; `SubAccount2Entry::abstraction`
  is `SubAccountAbstraction` (bytes 0..4, `default` omitted).

The handler's own `clearinghouseState` and `spotClearinghouseState` answers had the same
faults (reduced margin summary, no `entryNtl`). Second version of this packet:

- `PerpClearinghouseSummary` now holds both margin summaries and
  `crossMaintenanceMarginUsed`; the handler writes it with the user's `asset_positions` rows
  through `clearinghouse_state_json`. A user without an account gets
  `PerpClearinghouseSummary::empty(exchange_time_ms)` (all `"0.0"`), as `0x2b91f90` answers
  with the values of an empty account (`RE-012-i3929-clearinghouse-state-reply`).
- `InfoStateSnapshot::spot_balances: Vec<SpotBalanceSummary>` is replaced by
  `spot_states: SpotStateReply` (`SpotBalanceSummary` is removed); an unknown user gets
  `{"balances":[]}`.
- Why the nested values are the standalone replies: arm 8 (`0x2efa180`) calls `0x2f13fb0` at
  `0x2efa1d1`, the function the row writers reach through `0x2ec96e0` and `0x2eaefc0`; arm 9
  (`0x2efe550`) calls `0x2f0eb30` at `0x2efe5a1`, reached by the rows through `0x2ebd2c0`
  (`RE-012-i11361-sub-accounts` item 4).

## Implementation and comparison

`src/info-api/tests/sub_accounts_115.rs` reads the four TSV files with `include_str!`, parses
each nested arm-8 and arm-9 value of `rows.tsv` back into `ClearinghouseStateReply` /
`SpotStateReply` (every key must be consumed, so a field the types cannot hold fails), and
requires:

- each nested value written alone to equal the node's value (15 clearinghouse: 7 in subAccounts rows, 8 DEX pairs in subAccounts2 rows; 14 spot);
- `sub_accounts_json` / `sub_accounts2_json` over each case's rows to equal the node's whole
  reply (6 + 6 replies: `null`, `[]`, one to three rows; names with every escape class
  including `\b`/`\f`, DEL and non-ASCII; addresses `0x00..0xff`; `time` up to 2^64-1; DEX
  names empty, `xyz`, `flx`, `abc` and an escaped one; portfolio fields present and absent);
- the same bytes through `InfoApiServer::handle_post` with the rows stored for one owner;
- all five abstraction bytes (0 omitted, 1..4 named) to occur in the subAccounts2 vectors;
- each of the 15 arm-8 values stored for one user to come back byte for byte from the
  handler's `clearinghouseState`, and each of the 14 arm-9 values from
  `spotClearinghouseState`; an unknown user at exchange time 0 to get the first row's value
  (a fresh sub-account: all `"0.0"`, `time` 0) and `{"balances":[]}`.

Controls (`controls.sh`, each fault restores the file afterwards; output in `offline.log`):
`time` before `assetPositions`, no `crossMarginSummary`, no `totalMarginUsed`, `abstraction`
written for 0, balances without `entryNtl`; in the handler, an absent user answered at a fixed
time, and a stored spot state dropped unless portfolio margin is enabled. 7/7 rejected.

## Results and limitations

- 12/12 #115 replies (14 rows) equal the info-api writers and handler after the corrections,
  and the handler's clearinghouseState and spotClearinghouseState answers equal all 15 + 14
  nested node values.
- The amounts are compared as text taken from the node's output, so this does not test the
  f64 formatter (that is `RE-015-i3921-info-reply-bytes-115` finding 3) nor the values the
  state queries compute. Positions inside the clearinghouseState are not exercised.
- The info-api `subAccounts` and `clearinghouseState` handlers do not refuse an unknown DEX
  as `0x297acc0` and `0x297bb50` do (`RE-012-i11361-sub-accounts` item 1); the
  `ignorePortfolioMargin` flag of `spotClearinghouseState` (ECX of `0x296a390`) is parsed but
  does not select between stored states. Not changed here.
- `RE-001-node115-integration-20261217/info-query-links/probe.rs` (a historical probe compiled
  only by hand into a copy of an older tree) builds the old `PerpClearinghouseSummary`; it is
  left as recorded.
- No gate change requested.

Next question: run arm 8 on a clearinghouse value with cross and isolated positions (writer
`0x2f06b30`) and compare the handler's `assetPositions` with it, then the DEX refusal of
`0x297bb50` in the handler.
