# RE-015 #3921: who writes `cumLedger` in node #115, and what each one adds

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the stores, the calls and the interpreted runs; the names of the actions and
  fields are inferred. The list of writers has a limit, see "Limits of the census".
- Scope included: every direct call of the two functions that insert a user row, the stores to `+0x10` and `+0x18`
  of rows found in another way, the accrual `0x2a8a8e0`, and the whole of `usdSend`, `0x2bfb080`.
- Scope excluded: the price of a token (`0x3bf61d0`, `0x434f790`), and what the writers of the second
  layout add. Their addresses are listed, their amounts are not.

`cumLedger` of `webData2` and `webData3` is the `i64` at `+0x10` of the user row, in cents
([RE-015-i3921-web-data-state-115](../RE-015-i3921-web-data-state-115/README.md)).

## Reproduce

    python3 -B research/work-items/RE-015-i3921-cum-ledger-writers-115/verify.py

It needs capstone and the pinned ELF, takes about 20 seconds, and never runs the target natively.
`census.py stored PART PARTS` repeats one part of the long search behind `stored.tsv` (about 10 minutes for all
parts on 8 cores).

## Writers

A row is 0x60 bytes and its value starts at `+8`. `0x26f6bd0` inserts a row for signed actions (22 calls), and
`0x4ef54c0` through `0x582c250` for the other layout (83 calls). `created.tsv` has what each of the 105 callers
stores through the pointer it gets back.

| | `+0x10` | `+0x18` alone |
| --- | --- | --- |
| Signed actions | `0x2a8a8e0` | `0x2a82ea0`, `0x2a83960` |
| Other layout | 26 functions, in `verify.py` as `OTHER` | `0x54df920`, `0x54e03e0`, `0x54e0ec0`, `0x54e1040` |

So one function adds to `cumLedger` for all signed actions:

    0x2a8a8e0(state, user, delta, flag, alt)
        row[+0x10] += delta / 10000
        row[+0x18] += (flag ? alt : delta) / 10000

`RE-004-i3908-b6-user-totals` matches the bytes of this function. Both divisions truncate toward zero, for each call on its own, and both sums saturate. `accrue.tsv` has 22 runs.

## Calls

`calls.tsv` has the 25 calls with the instructions that set the arguments. `delta` has 6 decimals.

| Call | Action | `delta` |
| --- | --- | --- |
| `0x2bfb753`, `0x2bfb774` | `usdSend` | sender: minus the amount; receiver: the amount minus the fee |
| `0x2c3f2f1` | `withdraw3` | minus the amount, with the fee |
| `0x2c0129b` | bridge deposit | the amount |
| `0x2c00c44`, `0x2c00c54` | `subAccountTransfer` | minus and plus the amount |
| `0x2c3e27a`, `0x2c3e5a1`, `0x2c3e5be` | `createVault` | leader: minus the fee; vault: the deposit; leader again: 0, with the deposit in `+0x18` |
| `0x2c405f5`, `0x2c4065b` | withdrawal from a vault | vault: minus the amount; depositor: 0, with the amount in `+0x18` |
| `0x2bde10e` | `vaultDistribute` | the vault |
| `0x2bfbb4e` | `claimRewards` | the value |
| `0x2bfc14d` | fee of a spot transfer | minus the value |
| `0x2bfe649`, `0x2c01e64` | `spotSend` | sender: minus the value; receiver: the value |
| `0x2c42044`, `0x2c42084` | transfer to a HIP-3 liquidator | read only |
| `0x2bfd1fe`, `0x2bfd26d`, `0x2bfd334`, `0x2c01696`, `0x2c02090`, `0x2c02708`, `0x2c02c7d` | other spot paths | read only |

`usd_send.tsv` has 16 runs of the whole `usdSend` with the parsers of its texts. The fee and the balance move
return what the row says. The other actions are read from the instructions. The comparisons that ran
`0x2a8a8e0` for them are in RE-011-node115-withdraw3 and RE-004-i3908-spot-send-fee-paid.

## Limits of the census

- `stored.tsv` follows each of the 421 instructions that take the address of a user map. For 377 it saw every path to
  the end. **For 44 (`budget`) it stopped after 2.5 million steps**, so a store behind them could be missing.
- All stores it found to `+0x10` or `+0x18` are also in `created.tsv`, except `0x581a295`. That one is the
  reader index of a channel: its object is not a user row.
- Only direct calls are followed. A write of a whole row, as in a decoder or a clone, is not in the list.

## Rust result

`src/hl-node/src/cum_ledger.rs` adds these amounts for `usdSend`, `withdraw3`, deposits, sub-account and vault
transfers, `spotSend` and `subAccountSpotTransfer`; `claimRewards` did so before. `webData3` and `webData2` answer
from it. `webData3` has a row for Main and for each created DEX, whose capped markets come from
RE-012-i11361-capped-perps. `webData2` answers only while there is no created DEX. Tests:

- `spot_send_fee_is_paid_as_0x2bfc4e0_and_0x2bfbe20` compares the cents of both users with 552 interpreted
  sends of RE-004-i3908-spot-send-fee-paid, of which 228 change them.
- `moves_between_accounts_and_vaults_add_to_cum_ledger`, `a_quorum_of_validators_credits_a_deposit` and
  `web_data_reports_the_moves_of_a_user` (with a restart and both HTTP replies).

The server still answers 500 when it cannot know the number:

- A state file from before this change does not say what it left out.
- A move of a token that is in a spot pair needs the price of `0x3bf61d0`, which `hl-node` does not have. Those
  users are stored with their accounts (`Coverage::unpriced`).
- Users who lead a vault or have a part of one have no reply, and `webData2` has none for users with positions,
  orders, TWAPs or spot balances. #115 was not run on such users.

## Controls

`verify.py` rejects four changed instructions: the divisor shift, the choice of `alt`, the sign of the
sender's amount and the fee of the receiver.
