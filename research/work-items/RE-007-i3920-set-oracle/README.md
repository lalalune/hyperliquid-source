# RE-007 · #3920 · How node #115 applies `setOracle` to a HIP-3 DEX

What does node #115 do when a deployer sends `perpDeploy` / `setOracle`: which
checks does it make, in which order, and which prices does it store?

- Component ID: `dex-registry` (issue #3920), used by `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `5d3298f54c`. No reference source.
- Claim status:
  - Observation: the anchors, tables, bodies and records that
    [`verify.py`](verify.py) derives from the target bytes. It runs the deploy
    dispatcher `0x2c47660` from its entry until it returns, in
    `tools/x86_115.py`. The captured node is never executed. The DEX is made by
    the constructor, the asset step and the commit of the target.
  - Inference: the role names. "Last trade" for word +0x108 of the book row
    comes from earlier packets.
  - Open: see Limits.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

## Answer

`setOracle` is raw tag 2 (tables `0x60a7a8`, `0x60a848`: `0x2c4797b`, body
`0x2c48da7`; admission `0x5fe5ac`: `0x294814a`). The action holds the DEX name, a map from coin
to oracle price, a list of such maps with mark prices, and a map with prices of
the asset on other markets. The checks run in this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | name longer than 100 bytes; no such DEX | `0x2c4797b` | 0x158; 0x156 |
| 2 | more than 10,000 oracle prices, external prices, mark maps, or prices in one mark map | `0x2c47d63`, `0x2c47dc0`, `0x2c47ea7`, `0x2c481e6` | 0x158 |
| 3 | the DEX is disabled | `0x2c47660` | 0x178 |
| 4 | the caller is neither the deployer nor a sub-deployer for action 9 | `0x2c47b33` | 0xf4 |
| 5 | per coin (oracle, external, then mark maps): longer than 100 bytes; no such DEX; no such asset; an asset of another DEX | `0x2c485d0`, `0x2c66560` | 0x158; 0x156; 0x68; 0xf8 |
| 6 | a Star DEX | `0x2c49ef3` | 0x156 |
| 7 | per oracle text, then per external text: longer than 100 bytes; not a decimal | `0x4528e00` | 0x158; 0xb0 |
| 8 | an asset that trades has no external price | `0x4527c00` | 0xf0 `externalPerpPxs missing perp` |
| 9 | more than two mark maps | `0x4527c26` | 0xf0 `too many mark px inputs` |
| 10 | the mark texts, as in 7; no mean of two marks | `0x4527c00` | 0x158; 0xb0; 0xf0 `invalid mark pxs Perp(20001)` |
| 11 | less than 2.5 s since the last update (2.5 s is enough) | `0x2bf2f95`, `0x2bf30ac` | 0x7c |

Then the prices are written:

- The mark price is the median of the submitted marks and the last trade. With
  an even number it is the mean of the two in the middle. The last trade counts
  also when no mark was sent and when it is 0.
- A price that changes by more than the factor at row +0x470 from the daily
  price of its lane is left out, with a warning. The time of the lane still
  changes.
- A mark price moves by at most 1 % per update. Beyond that it is clamped, with
  a warning.
- A price that has no fixed-point form (zero, negative, too large) is left out,
  with a warning. So is a missing oracle price of an asset that trades. These
  lanes keep price and time. For halted assets a missing price is not reported.
- The time of the update goes to row +0x4f0 and +0x4fc.

A success with warnings has result byte 0xc and a list of texts, else 0xe. A
refusal changes nothing. A success changes only the lanes and the two times.

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 280 records with 293 actions: 197 accepted and 96
  refused (0x68 16, 0x7c 4, 0x156 7, 0x158 26, 0x178 4, 0xb0 14, 0xf0 13, 0xf4 6,
  0xf8 6). They hold number texts at the bounds, each pair of refusals that
  the order in the table needs, medians, the 1 % step, the daily factor at
  both ends, and the 2.5 s to the nanosecond.
- [`bodies.tsv`](bodies.tsv): the 209 function bodies that ran, with digests.
- [`offline.log`](offline.log): the complete output of `verify.py`, the
  mutation run, and the tests.
- Code controls: 12 patches of single bytes, each changes records.
- The two other copies of the dispatcher, `0x55aca20` and `0x55b2720`, give the
  same records. The first also writes a log record per update.
- Rust controls: [`mutate.py`](mutate.py) changes one rule in a copy of the
  crate; 27 of 27 fail the replay.

Modelled: the allocator, the libc memory functions, the panic slots, the
monotonic clock, rayon's current worker (no pool), the log writer of the copy
`0x55aca20`, and for `haltTrading` in the set-up the stake check. The words that a
record sets by hand (last trade, lane, factor, disabled byte, Star tag, grants)
are in its second column.

## Reconstruction

`action_dispatch::deployer_oracle` (`src/action-dispatch/src/deployer_oracle.rs`)
holds the rules and gives the warnings. It uses the price write
(`clearinghouse::oracle_write::write_prices`) that is already in the tree. The
replay `src/action-dispatch/tests/deployer_oracle_115.rs` covers 265 actions; the
28 records that end at the name, the permission, the disabled byte or the Star
tag are left to the node.

`src/hl-node/src/perp_deploy/oracle_update.rs` applies the action in signed
blocks. Before, a block with it was refused. The node also rolls the daily
prices of its DEXes in the first begin-block work of a UTC day (`0x2be254c`,
RE-007-i3916-risk-oracle-daily-roll). The test
`signed_oracle_updates_give_the_results_of_the_target` sends the records through
signed blocks: 167 accepted and 72 refused. It leaves out 50 records whose
state the node has no action for (Star, books, factor 0) or whose times go back
or past midnight. `new_prices_and_the_daily_roll_survive_a_restart` covers the
2.5 s, the factor, the roll and the checkpoint.

The deployment section of the checkpoint has form 3, with the lanes and the time
of the last update. The node refuses HIP-3 rows of the older forms by name.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-set-oracle
python3 -B $p/verify.py
python3 -B $p/mutate.py
cargo +1.95.0 test --locked --offline --manifest-path src/action-dispatch/Cargo.toml --test deployer_oracle_115
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib deployment_tests
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- The DEX of the records has no users, and its books are empty. What an update
  does to positions (funding, liquidation) and with a best bid and ask is
  not shown.
- The node drops the warnings and the texts of status 0xf0. Its action results
  hold only the number.
- `setOracle` for a Star DEX (raw 17) is another action. The node still refuses
  a block with it, and one with `migrateDexQuoteToken`.
- The wire order of duplicate coins is not established. The node refuses a
  block with a duplicate.
- No window is registered, and no progress gate is requested.
