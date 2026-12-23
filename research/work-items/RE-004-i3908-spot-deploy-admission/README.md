# RE-004 #3908: the checks of spotDeploy's handler 0x2948700 and its registerSpot arm, run from #115 bytes

- Component ID: `assets` (issue #3908)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  `spot_deploy` and `spot_pairs`
- Scope included: `0x2948700` (FDE `..0x29491c7`) from its entry to its jump table for all sixteen
  actions, with `0x2c58950` (786 B), `0x2a8a770` (367 B), `0x2c57b00` (897 B), `0x2358cb0`,
  `0x22b3000` and `0x3c07600`; and the `registerSpot` arm `0x29489dd` to the handler's return, with
  `0x2c56940` and `0x2c53850` real
- Excluded: the other fifteen arms (a run stops at `0x29487c4`, the first instruction after the
  checks); the caller of the handler and what a refusal does to the sender. No gate change, no byte
  window registered.

## Method

[emulate.py](emulate.py) uses the machine and exchange of
[RE-004-i3908-spot-pair-registration](../RE-004-i3908-spot-pair-registration/README.md), whose README
lists what is served by Python instead of target bytes. It adds the fields below and serves the
LazyLock `0x64fd9b0` (the record of an address that has none) as its constructor `0x3d1e770`
(43 B) leaves it. Hash tables with more than one entry are placed with the target's own hashes
(`0x2b6e540`, `0x47172c0`). For the fifteen other actions the run fails if any byte of the
exchange changes. [cases.tsv](cases.tsv) has 2,390 rows; [states.tsv](states.tsv) holds the class
and outcome sets, the pair packet's `states.tsv` the rest. The captured binary is never executed.

## Observations

`0x2948700(out, action, sender, exchange)`. The result's first byte is `0xf` for a refusal (tag at
`+0x10`, payload from `+0x18`) and 9 for a registered pair (index at `+8`). The checks, in order:

1. **Switch**: exchange `+0x42ac` nonzero answers `0x108`.
2. **Owner**, `0x2c58950` (jump table `0x60aeac`):
   - `registerToken`, `registerToken2` and `registerSpot` are not checked here;
   - `setDeployerLabel`: the sender must be the deployer of some token, else `0xee` "deployer has
     not deployed a spot token"; the address is compared as it is;
   - `registerHyperliquidity`: the pair index answers `0x154` from `0x0ccccccccccccccc` up, `0x66`
     from 10,000 up or past the pairs, then stands for its base token;
   - the other eleven name a token: `0xfa`, without an index, if it is past the rows.
   - The token's deployer must equal the sender, else `0xef`. The zero address and the signers of
     active validators (`0x36c8430`) are "none" here, so they match exactly the tokens that have
     no deployer, and a validator that deployed a token itself does not match it.
3. **Class**, `0x2a8a770` then byte `+0x3c` of the sender's record (exchange `+0x968`; no record is
   class 0): 0 to 2 pass, 4 needs `+0x7b8`, any other needs `+0x7b9`, else `0x185`. This is the rule
   `action-dispatch` already has for transfers.
4. **Outcome tokens**, `0x2c57b00` (jump table `0x60ae6c`): `0x191` "action not allowed for outcome
   deploy" if `0x3c07600` classifies the action's token, or either token of the pair for
   `registerSpot` and `registerHyperliquidity`. A token linked to an outcome with no record counts
   too. For `registerSpot` the token indices are checked first, base then quote (`0xfa` with the
   index), so the same test in `0x2c56940` is never the one that answers. The token and label
   registrations are not checked.

`registerSpot` therefore reaches its own refusals ("cannot use USDC as base token", the deployer
test and the rest) only after the class and outcome checks, unlike every other action.

A pair whose base is past the token rows panics at `spot_meta.rs:119:33` (a constructed state).

## Comparison and controls

- `handler_checks_and_registers_as_0x2948700` in `src/hl-node/src/spot_deploy/tests.rs` replays all
  2,390 rows: outcome, and for `registerSpot` the pairs, listings, books, auction, balances, fees and
  event.
- 12 target byte patches each change rows; 12 mutations of `spot_deploy.rs` ([mutations.sh](mutations.sh))
  each fail the test. Output in [offline.log](offline.log).

## Not established

- Where the action's fields sit is taken from
  [RE-005-node115-spot-deploy](../RE-005-node115-spot-deploy/README.md) and confirmed only for the token
  or pair index the checks read.
- The three token sets and the class records are built here, not taken from a captured state.
- hl-node's blocks do not decode `spotDeploy`; nothing calls `DeployGate` outside the test yet.

```
python3 research/work-items/RE-004-i3908-spot-deploy-admission/verify.py
python3 -m unittest tests.test_assets_spot_deploy_admission_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib spot_deploy
bash research/work-items/RE-004-i3908-spot-deploy-admission/mutations.sh
```
