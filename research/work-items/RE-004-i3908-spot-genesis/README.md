# RE-004 #3908: spotDeploy's genesis arm, run from #115 bytes to the handler's return

- Component ID: `assets` (issue #3908)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  `spot_deploy::DeployGate::genesis` and `clearinghouse`'s `genesis_payout`
- Scope included: the handler `0x2948700` for `genesis` with `0x3bfa810`, `0x2c52480` (2,212 B),
  `0x3bf5120` (3,731 B), `0x3bf9d10`, `0x3bfb650`, `0x3d9ce70`, `0x3ec09f0`, `0x38daf80`, `0x4221a90`,
  `0x3bfd3c0`, `0x3d5e540`, `0x46aa2e0`, `0x3bfa910` and `0x3c003c0` real
- Excluded: the event recorder `0x3fbb2a0` (its arguments are read), maps in their tree form at the top
  level, and the `userGenesis` arm that stages the genesis
  ([RE-004-i3908-spot-user-genesis](../RE-004-i3908-spot-user-genesis/README.md)). No gate change, no byte
  window registered. `0x2c52480` has two more copies, compared as bytes in
  [RE-004-node115-spot-deploy-genesis-55c2510](../RE-004-node115-spot-deploy-genesis-55c2510/README.md).

## Method

[emulate.py](emulate.py) uses the machine and exchange of
[RE-004-i3908-spot-deploy-admission](../RE-004-i3908-spot-deploy-admission/README.md). rayon's
thread-local `0x5bbd780` is served as a worker of a registry of 0 threads, so `0x3d9ce70` folds the holders
in order without splitting; that the split run gives the same rows is assumed. [cases.tsv](cases.tsv) has 622
rows: 227 succeed, 141 of them with shares for the holders of other tokens, 160 with random holders,
supplies and shares. A run fails if anything changes besides the balances, the max supply, the
credited map, the event record and book prices. The captured binary is never executed.

## Observations

`0x2c52480` parses the max supply as `u64` (`0xbc` with 0 empty, 1 not a digit, 2 too large; over 100 bytes
`0x158`), after `0x3bfa810` has refused a token that has a max supply, and USDC. Then `0x3bf5120`, in this
order, each `0xf9` with a text:

1. at least 100M lots; the product saturates to `u64::MAX` (`0x3bf5190`);
2. "missing token genesis information";
3. the staged total: "genesis supply error" on overflow, "genesis max supply incorrect" unless it equals
   the max supply;
4. the Hyperliquidity balance: zero with `noHyperliquidity`, else at least 1% of the supply unless the
   chain byte (exchange `+0xb9a`) is 0 or the token is named `HYPE`.

What it pays:

- A staged user who is blacklisted gets nothing, but its balance counts in the total, so **the balances
  can add up to less than the max supply**.
- Each existing token's share goes to its holders above the dust limit (1e-6 of that token's supply), at
  least one lot of the new token each. For the token at exchange `+0x88` with `+0x80` = 1, a holder's
  weight is **its stake with validators** (`0x4221a90` on exchange `+0xe78`), not its balance (`0x38db06b`).
- The price is `10^12 * 10^(wei - sz) / supply`, at least 1 (`0x46aa2e0`). It sets each credit's entry
  notional and the price (book `+0x108`) of the token's pairs quoted in USDC.
- The new max supply is stored; the staged genesis is not removed. Each user gets one event with the amount
  in whole tokens, a user with a balance of 0 too.

## Corrections to `clearinghouse`

`validate_genesis_supply_and_hyperliquidity` had been transcribed and never run against the target. It
tested the Hyperliquidity balance before the total, so it named another refusal when both fail, and gave an
error of its own when the 100M lots overflow. The payout was missing; the existing distribution by balance is
now shared with it, and the stake weight is new.

## Comparison and controls

- `genesis_runs_as_0x2948700` in `src/hl-node/src/spot_deploy/tests.rs` replays all 622 rows: outcome,
  balances, max supplies, book prices, credited map and events.
- 12 target byte patches each change rows; 14 Rust mutations ([mutations.sh](mutations.sh)) each fail the test.
  Output in [offline.log](offline.log).

## Not established

- "invalid genesis distribution" (`0x7bb10b`) and tag `0xc3` were not reached: a token whose lot is not a
  `u64` panics first (`spot_meta.rs:1206:57`), and the sums cannot overflow once the total equals the supply.
- The texts "could not distribute" and the like (tag `0x109`) are replaced by "unable to distribute genesis
  tokens to users" and do not leave the handler.
- The ledgers of hl-node have no credited map. Signed blocks reach `DeployGate::genesis` since
  [RE-004-i3908-spot-token-actions-block](../RE-004-i3908-spot-token-actions-block/README.md).

```
python3 research/work-items/RE-004-i3908-spot-genesis/verify.py
python3 -m unittest tests.test_assets_spot_genesis_115
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib spot_deploy
bash research/work-items/RE-004-i3908-spot-genesis/mutations.sh
```
