# RE-004 #3908: the six spotDeploy arms that change one token's row or quote status, run from #115 bytes

- Component ID: `assets` (issue #3908)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  `spot_deploy::DeployGate::switch_token` and with `spot_deployment`'s fee share and disable arms
- Scope included: the handler `0x2948700` from entry to return for `setFullName`,
  `setDeployerTradingFeeShare`, `enableFreezePrivilege`, `freezeUser`, `revokeFreezePrivilege` and
  `disableQuoteToken`, with their functions `0x2c54190`, `0x421e240`, `0x2c58880`, `0x2c56a80`,
  `0x2c55040`, `0x3c4a580`, `0x2c579f0`, `0x2c53550` and the reserve removal `0x3ce6d20` real
- Excluded: the order cancellation these arms start (`0x23e3680`, `0x2d34a60`, `0x241a3c0` for one user;
  `0x23e8450`, `0x2d324a0` for all): its calls and arguments are recorded, not run. They run in
  [RE-004-i3908-quote-token-cancels](../RE-004-i3908-quote-token-cancels/README.md). The other arms. No
  gate change, no byte window registered.

## Method

[emulate.py](emulate.py) uses the machine and exchange of
[RE-004-i3908-spot-deploy-admission](../RE-004-i3908-spot-deploy-admission/README.md) and lists what it
adds. [cases.tsv](cases.tsv) has 1,655 rows. A run fails if anything but the token's row, the status
map or the reserve map changes. The captured binary is never executed.

## Observations

| Arm | Function | Row | Rule |
|---|---|---|---|
| `setFullName` `0x2948c1a` | `0x2c54190` | `+0x68` | over 100 bytes `0x158`; then "full name already set", which an empty stored name also answers; then 1 to 50 bytes |
| `setDeployerTradingFeeShare` `0x2948a4f` | `0x421e240`, `0x2c58880` | `+0x118` | over 100 bytes `0x158`; not a percentage `0x13b`; then the rule `node115-assets` already has |
| `enableFreezePrivilege` `0x29489b9` | `0x2c56a80` | `+0x10` | see below |
| `freezeUser` `0x2948a11` | `0x2c55040`, `0x3c4a580` | `+0x10` | needs the privilege; at most 1,000 users |
| `revokeFreezePrivilege` `0x2948d9d` | `0x2c579f0` | `+0x10` | refused while users are frozen; a token without the privilege succeeds |
| `disableQuoteToken` `0x2948b9a` | `0x2c53550` | none | status, reserves, all orders |

- `enableFreezePrivilege`: after the token's genesis (a key in exchange `+0x590`; USDC always counts) it
  answers `0xf9`, unless the token has a quote status other than 1. For USDC with such a status it is
  `0x101`. A token that has the privilege already gets a new empty set (`0x2c56d43`), so **its frozen
  users are released** and no error is given.
- `freezeUser`: the limit is tested before the insertion (`0x3c4a5b6`), so with 1,000 users frozen even a
  user already in the set is refused. Freezing cancels that user's orders in each listed pair of the
  token, in the row's order; unfreezing cancels nothing.
- `disableQuoteToken` also removes the reserve accumulator (exchange `+0x4038`) of every pair quoted in
  the token before it cancels their orders, as
  [RE-007-i3920-spot-collateral](../RE-007-i3920-spot-collateral/README.md) read from the code.
- If a pair has no book, the node panics at `l1/src/books.rs:19:47` after the set has changed (a
  constructed state).

## Comparison and controls

- `token_switches_as_0x2948700` in `src/hl-node/src/spot_deploy/tests.rs` replays all 1,655 rows: outcome,
  full name, frozen users, fee share, status map, reserves dropped, and that nothing else changed. The four
  arms new here also compare the refusal texts and the cancellations asked for. `setDeployerTradingFeeShare`
  and `disableQuoteToken` run the functions signed blocks reach in `hl-node` since #3920
  (`spot_deployment::set_fee_share`, `SpotMarketInputs::disable`), with empty books; those give the tag only.
- 13 target byte patches each change rows; 14 Rust mutations ([mutations.sh](mutations.sh)) each fail the
  test. Output in [offline.log](offline.log).

## Not established

- What the cancellations do; `switch_token` returns the pairs of a freeze as a list, and a block cancels
  the orders in them.
- `enableQuoteToken` (`0x2948982`) was not run through the handler; its functions are covered by the
  earlier quote token packets.
- Signed blocks of hl-node reach `switch_token` since [RE-004-i3908-spot-token-actions-block](../RE-004-i3908-spot-token-actions-block/README.md).

```
python3 research/work-items/RE-004-i3908-spot-token-switches/verify.py
python3 -m unittest tests.test_assets_spot_token_switches_115
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib spot_deploy
bash research/work-items/RE-004-i3908-spot-token-switches/mutations.sh
```
