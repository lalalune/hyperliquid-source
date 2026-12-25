# RE-004 #3908: spotDeploy's userGenesis arm, run from #115 bytes to the handler's return

- Component ID: `assets` (issue #3908)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  `spot_deploy::DeployGate::user_genesis`
- Scope included: the handler `0x2948700` for `userGenesis` with `0x3bfa810`, `0x2c55a20` (3,558 B),
  `0x3bf9590` (1,918 B), `0x3bfa400`, `0x3bfb650` and what it calls, `0x3bf9360`, `0x3bfbef0` and
  `0x3bfc380` real
- Excluded: the initializer behind the Once `0x64f01d8` (set to complete); staged maps in their tree form;
  sub-account maps with more than one entry. No gate change, no byte window registered.

## Method

[emulate.py](emulate.py) uses the machine and states of
[RE-004-i3908-spot-genesis](../RE-004-i3908-spot-genesis/README.md), rayon's thread-local included.
[cases.tsv](cases.tsv) has 1,054 rows, 273 of which stage something. A run fails if anything but the staged
genesis (exchange `+0x570`) changes, or if a refusal changes it. The captured binary is never executed.

## Observations

The refusals, in order (`0xee` with a text unless said otherwise):

1. the token is USDC or past its genesis: `0xf9`;
2. a blacklist list, even an empty one, on chain 3 (exchange `+0xb9a`): `0x91` (`0x2948df1`);
3. more than 10,000 rows in one of the three lists: `0x158`;
4. unless the sender is the zero address: more than 2 existing tokens in the request, or over 10,000 users or
   2 existing tokens **together with those staged before**. The Hyperliquidity address is not counted
   (`0x3bf9a48`). An unknown existing token is `0xfa` here;
5. the blacklist rules of `0x3bfa400`: at most 1,000 changes, alone in the request, and no balance for a
   blacklisted user;
6. a user that is a vault (`+0xa18`) or a sub-account (`+0x3ca0`);
7. the users' amounts, then per existing token: known (`0xfa`), "missing token max_supply", its amount, and
   **its share must be distributable to today's holders** (`0x2c56197` calls `0x3bfb650` and drops the result),
   else `0xf9` "unable to distribute genesis tokens to users". An amount of 0 can therefore not be staged for
   an existing token.

An amount over 100 bytes is `0x158`, one that is not a `u64` `0xbc` with the kind. Accepted balances replace
earlier ones, zero included. A blacklisted user loses its staged balance (`0x3bfc380`) and does not get it back
when it is taken off the blacklist. An empty blacklist list alone creates an empty staged genesis.

## Comparison and controls

- `user_genesis_runs_as_0x2948700` in `src/hl-node/src/spot_deploy/tests.rs` replays all 1,054 rows: outcome
  and staged genesis.
- 11 target byte patches each change rows; 14 Rust mutations ([mutations.sh](mutations.sh)) each fail the test.
  Output in [offline.log](offline.log).

## Not established

- What reads the staged genesis besides the `genesis` arm.
- hl-node's blocks do not decode `userGenesis`; nothing calls `DeployGate::user_genesis` outside the test yet,
  and `token_to_genesis` is not in the stored ledgers.

```
python3 research/work-items/RE-004-i3908-spot-user-genesis/verify.py
python3 -m unittest tests.test_assets_spot_user_genesis_115
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib spot_deploy
bash research/work-items/RE-004-i3908-spot-user-genesis/mutations.sh
```
