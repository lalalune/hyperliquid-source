# RE-007 · #3920 · How node #115 applies `migrateDexQuoteToken`

What does node #115 do when a deployer sends `perpDeploy` /
`migrateDexQuoteToken`: when does it refuse, and which parts of the old DEX does
the new one get?

- Component ID: `dex-registry` (issue #3920), used by `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `5d3298f54c`. No reference source.
- Claim status:
  - Observation: the tables, anchors, bodies and records that
    [`verify.py`](verify.py) derives from the target bytes. It runs the deploy
    dispatcher `0x2c47660` from its entry until it returns, in
    `tools/x86_115.py`. The captured node is never executed. The old DEX is made
    by the constructor, the asset step and the commit of the target.
  - Inference: the role names.
  - Open: see Limits.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

## Answer

`migrateDexQuoteToken` is raw tag 16 (tables `0x60a7a8`, `0x60a848`: `0x2c47777`,
`0x2c4892d`; admission `0x5fe5ac`: `0x2948084`). The action holds the name of the
old DEX, and name, full name, collateral token, optional oracle updater and Star
flag of the new one. The body is `0x2c44c50`. The checks run in this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | old name longer than 100 bytes; no such DEX | `0x2c47777` | 0x158; 0x156 |
| 2 | state of the old DEX: not disabled; disabled by the validators; migrated before | `0x2c480f2` | 0xf0 `perp DEX not disabled`; 0x178; 0xf0 `perp DEX already migrated` |
| 3 | the caller is neither the deployer nor a sub-deployer for action 21 | `0x2c481b7` | 0xf4 |
| 4 | new name longer than 100 bytes | `0x2c49bc4` | 0x158 |
| 5 | the old DEX is itself the result of a migration (row +0x469) | `0x2c44dc8` | 0x156 |
| 6 | collateral of the old DEX, by exchange +0xb9a: 4 for network 0, any for 1 and 2, 0x168 for the others | `0x2c45086` | 0x101 |
| 7 | account class of the deployer | `0x2c450f1` | 0x180 |
| 8 | stake of the deployer, without an extra amount | `0x2c45181` | its result |
| 9 | the old collateral is still an enabled quote token | `0x2c45270` | 0xf0 `quote token is not disabled` |
| 10 | all checks of the constructor of a new DEX (names, token, Star) | `0x4469de0` | 0x158, 0xfa, 0x101, 0xf0 |
| 11 | per asset, the checks of a registration | `0x38b3f90` | 0x68, 0x152, 0x16a |

The new DEX has:

- the names, collateral and updater of the action, and the deployer and the
  limits of the old DEX;
- the custom margin tables of the old DEX under the same IDs;
- its assets in the same order, with the new prefix and the same decimals, table
  and margin mode. **The first price is the mark price of the old asset**, not
  its oracle price or last trade. It goes through the text of a binary64 number, so
  a price above 2^53 can change in its last digits. All assets are halted;
- the count of reserve deployments, and byte +0x469 set. It can therefore never
  migrate again.

It does not get the fee recipient, the caps, the sub-deployers, the funding
values, or the Star tag.

The old DEX keeps all its data and gets state 3 ("migrated"). The target writes
that state before it makes the new DEX (`0x2c44d07`), because one deployer can
have only one DEX that is not in state 3. A refusal puts the old state back
(`0x2c44f01`) and leaves no trace.

Before the dispatcher, the admission selects two keys: the old DEX and the Star
flag of the action (`0x2948084`, [RE-010-node115-hip3-key-pair](../RE-010-node115-hip3-key-pair/README.md)).
With different Star flags the node refuses with 0x19f. The records start behind
that check.

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 133 records with 134 actions: 47 accepted and 87
  refused (0x68 2, 0x101 11, 0x152 1, 0x156 6, 0x158 6, 0x16a 1, 0x178 2, 0x180 10,
  0xf0 35, 0xf4 12, 0xfa 1). They hold each state, permission,
  network, account class and quote token state, the lengths of all names, start prices up
  to 2^63 - 2, and pairs of refusals for the order in the table.
- [`bodies.tsv`](bodies.tsv): the 163 function bodies that ran, with digests.
- [`offline.log`](offline.log): the complete output of `verify.py`, the
  Rust controls and the tests.
- Code controls: 14 patches, each changes records.
- The two other copies of the dispatcher, `0x55aca20` and `0x55b2720`, give the
  same records.
- Rust controls: [`controls.sh`](controls.sh) changes one rule of the node at a
  time; the tests reject each of the ten.

Modelled: as in [RE-007-i3920-set-oracle](../RE-007-i3920-set-oracle/README.md),
and the account record (`0x2a8a770`, in the copies `0x4ef4480`) and the stake
check (`0x2c59480`, `0x55cfa30`, `0x55cf5d0`, always satisfied). The words that
a record sets by hand are in its second column.

## Reconstruction

`src/hl-node/src/perp_deploy/migration.rs` applies the action in signed blocks.
Before, a block with it was refused. `DexRegistry::register_with_assets` adds a
DEX with several assets in one step; `register_after_stake` is now the case of
one asset.

The test `signed_migrations_give_the_dexes_of_the_target` sends the records
through signed blocks and compares both rows: 36 accepted and 70 refused as in
the records, and 3 refused before the dispatcher because the Star flags differ. It leaves
out 25 records whose state the node does not have (another network, a live asset on a
disabled DEX, a record without its table, a token of more than four, Star).
`a_migrated_dex_trades_on_after_a_restart` disables, migrates, restarts, and
migrates the new DEX in vain.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-migrate-quote-token
python3 -B $p/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib deployment_tests::migration
bash $p/controls.sh
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- The old DEX of the records has no users. What a migration does to open
  positions and collateral is not shown.
- No record migrates a Star DEX to a Star DEX successfully: that needs assets
  with the same names in Main.
- The stake check always passes in the records. The node uses its own.
- The node drops the texts of status 0xf0. Its action results hold only the
  number.
- No window is registered, and no progress gate is requested.
