# RE-007 · #3920 · Which funding values a deployer can set on HIP-3 assets

What does node #115 check when a deployer sends `setFundingMultipliers`,
`setFundingInterestRates` or `setFundingClamps`, in which order, and where does
it store the values?

- Component ID: `dex-registry` (issue #3920), used by `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `1e06244e54dc28b25d8af2c23333f96667aced39`. No reference source.
- Claim status:
  - Observation: the anchors, FDE extents, tables and records that
    [`verify.py`](verify.py) derives from the target bytes. It runs the deploy
    dispatcher `0x2c47660` from its entry until it returns, in
    `tools/x86_115.py`. The captured node is never executed.
  - Inference: the role names. That the three maps are the ones the funding
    rate reads comes from RE-014-funding-rate-value-115 (`0x44d8590`, tracker
    at +0x18 of the same record).
  - Open: see Limits.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

## Answer

The actions are raw tags 8, 9 and 10. Each action image holds a map from coin
to a decimal text. The three bodies (`0x2c49967`, `0x2c48c28`, `0x2c497e8`)
call the same function `0x2c43530` with selector 0, 1 or 2. The checks run in
this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | more than 10,000 entries | `0x2c66730`, again `0x24a5370` | 0x158 |
| 2 | per coin, in byte order: longer than 100 bytes; no such DEX; no such asset; another DEX than the first coin. Also: no coin at all | `0x2c66730`, `0x2c66560` | 0x158; 0x156; 0x68; 0xf8 |
| 3 | the DEX is disabled | `0x2c47660` | 0x178 |
| 4 | Main, or the caller is neither the deployer nor a sub-deployer for action 15, 18 or 22 (raw 8, 9, 10) | `0x469e170` | 0xf4 |
| 5 | per entry: text longer than 100 bytes | `0x2c4374d` | 0x158 |
| 6 | per entry: the text is not a decimal | `0x43099f0` | 0xb0 |
| 7 | per entry: the decimal has no f64 | `0x5c44b40` | 0xaf |
| 8 | per entry: outside the bounds below | `0x2c437e3`, `0x2c437f5` | 0xf0 with a text |

| raw | action | smallest (`0x60f970`) | largest (`0x60f958`) | 0xf0 text |
| --- | --- | --- | --- | --- |
| 8 | `setFundingMultipliers` | 0 | 10 | `Invalid funding multiplier` |
| 9 | `setFundingInterestRates` | -0.01 | 0.01 | `Invalid funding interest rate` |
| 10 | `setFundingClamps` | 0 | 0.01 | `Invalid funding clamp` |

Both ends are allowed. When every entry passes, `0x2b6d730` puts each pair
(asset, f64) into one of three maps in the 0x200-byte record of the DEX (Vec at
exchange +0x3ac0): +0x60 multiplier, +0xa8 interest rate, +0xf0 clamp.

Consequences that the records show:

- One refused entry leaves all maps as they were.
- The maps keep the order of the first insertion. A new value for a known
  asset stays at its place.
- The value is the f64 of the decimal, and negative zero is stored as +0.
- An unknown coin and a mixed list are reported before the permission; a bad
  text or value only after it.

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 142 records with 152 actions: 93 accepted (0xe)
  and 59 refused (0x68 3, 0x156 1, 0x158 3, 0x178 4, 0xb0 20, 0xf0 17, 0xf4 7,
  0xf8 4). They hold value texts at both ends of each bound, exponents, signs,
  100 and 101 bytes, replacement, mixed lists, action maps as a ring and as a
  B-tree, up to 70 entries, and sub-deployer grants for the right and for the
  other actions.
- [`offline.log`](offline.log): the complete output of `verify.py`, the
  mutation run, and the tests.
- Code controls: 9 single-byte patches, each changes records.
- Rust controls: [`mutate.py`](mutate.py) changes one rule in a copy of the
  crate; 17 of 17 fail the replay.

Real code in the interpreter: the bodies that `verify.py` lists with their
digests, among them the decimal reader and its conversion to f64. Modelled: the
allocator, `memcmp`, `memcpy`, `memmove`, `memset` and the panic slots.
`bsr` of a zero source is defined in the packet (ZF set, destination poisoned),
because `tools/x86_115.py` stops there.

## Reconstruction

`DexRegistry::set_funding_values` (`src/dex-registry/src/registry/funding.rs`)
holds the checks and the maps. The group step is now one function for this and
for `set_margin_modes`; the replay and controls of
RE-007-i3920-set-margin-modes were rerun after that. Text to f64 is the
existing `action_dispatch::accounts::decimal_f64`.
`src/hl-node/tests/set_funding_values_115.rs` replays the 142 records with both.

`src/hl-node/src/perp_deploy.rs` now decodes the three actions. Before, a block
with one of them was refused. The node test
`signed_funding_values_apply_as_a_whole_and_survive_restart` sends signed
blocks, checks fifteen refusals with unchanged rows, reloads the checkpoint
from disk, and refuses four altered checkpoints. The deployment rows of the
local checkpoint have three more lists. There is no conversion for HIP-3 rows
that an older build wrote.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-set-funding-values
python3 -B $p/verify.py
python3 -B $p/mutate.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test set_funding_values_115
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- The two other copies of the dispatcher (`0x55aca20`, `0x55b2720`) were not run.
- The bound of 10,000 entries and status 0xaf were read, not run.
- The wire order of duplicate coins is not established. The node refuses a
  block with a duplicate, as for `setOpenInterestCaps`.
- The local node does not run funding on HIP-3 markets, so the values are
  stored and have no later effect there.
- No window is registered, and no progress gate is requested.

Next: `setMarginTableIds` (raw 6, body `0x2c4966e`). Its writer `0x4477d00`
goes on to the users of the DEX after it stored the ID.
