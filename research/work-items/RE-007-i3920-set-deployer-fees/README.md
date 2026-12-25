# RE-007 · #3920 · Which fee scale and growth mode a deployer can set on HIP-3 assets

What does node #115 check when a deployer sends `setDeployerFees`, in which
order, and what does it write?

- Component ID: `dex-registry` (issue #3920), used by `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `b2feeec38f367a7ae72ee7ee3c2385d270a92755`. No reference source.
- Claim status:
  - Observation: the anchors, tables, records and bodies that
    [`verify.py`](verify.py) derives from the target bytes. It runs the deploy
    dispatcher `0x2c47660` from its entry until it returns, in
    `tools/x86_115.py`. The captured node is never executed.
  - Inference: the role names, and that chain byte 3 is Mainnet.
  - Open: see Limits.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

## Answer

`setDeployerFees` is raw tag 13. Its action image holds a map from coin to
{scale text, growth byte} at +8. The checks run in this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | more than 10,000 entries | `0x2c66d00`, `0x24a49d0` | 0x158 |
| 2 | per coin, in byte order: longer than 100 bytes; no such DEX; no such asset; another DEX than the first coin. Also: no coin at all | `0x2c66d00`, `0x2c66560` | 0x158; 0x156; 0x68; 0xf8 |
| 3 | the DEX is disabled | `0x2c47660` | 0x178 |
| 4 | Main, or the caller is neither the deployer nor a sub-deployer for action 17 | `0x469e170` | 0xf4 |
| 5 | per entry, in `0x2c425d0`: | | |
| 5a | scale text longer than 100 bytes, or no number | `0x36cb1b0` | 0x158; 0xb0 or 0xaf |
| 5b | without growth mode: scale outside 0..=3 | `0x36cb3c3` | 0xf5 |
| 5c | with growth mode: scale below 0, or 10 and more | `0x36cb3b2` | 0xf6 |
| 5d | the DEX has a Star state | `0x2c43230` | 0x1a1 |
| 5e | growth mode, and the asset is blocked from it | `0x2c4323b` | 0xf7 |
| 5f | the state changes, and the last change is too recent | `0x2c43292` | 0xf0 |
| 5g | growth mode, and any asset of the DEX is blocked from it | `0x2c42df7` | 0xf7 |

The writer `0x448c930` runs only after the last entry has passed. One refused
entry leaves all fee states as they were.

- **The interval is 30 days on Mainnet (chain byte 3) and 60 seconds on every
  other chain** (`0x4564b0`, chosen at `0x2c42724`). The message is `can only
  change fee once every 30 days` on all of them.
- The first change of an asset is free, and so is an entry that changes neither
  scale nor mode. Such an entry also keeps the old time.
- An asset that is blocked stays blocked when its deployer sets a scale without
  growth mode (`0x2c42a84`).
- A state equal to the default (scale 1, no growth mode, no time) is not kept.

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 144 records with 172 actions: 100 accepted
  (0xe), the others refused with 0x68 (2), 0xb0 (10), 0xf0 (12), 0xf4 (5),
  0xf5 (12), 0xf6 (7), 0xf7 (10), 0xf8 (4), 0x156 (1), 0x158 (5), 0x178 (3) and
  0x1a1 (1). Every record compares all bytes of the image before and after.
- The two other dispatcher copies, `0x55aca20` and `0x55b2720`, give the same
  144 records.
- [`bodies.tsv`](bodies.tsv): start, end, digest and number of executed
  instructions of the 73 bodies that ran.
- [`offline.log`](offline.log): the complete output of `verify.py`, the
  mutation run, and the tests.
- Code controls: 13 single-byte patches, each changes records.
- Rust controls: [`mutate.py`](mutate.py) changes one rule in a copy of the
  crate; 20 of 20 fail the replay.

Modelled: the allocator, `memcmp`, `memcpy`, `memmove`, `memset` and the panic
slots. Fee states that exist before the first action are made by the target's own
writers `0x448c930` and `0x448d090`.

## Reconstruction

`DexRegistry::set_deployer_fees`
(`src/dex-registry/src/registry/deployer_fees.rs`) holds the checks and the
write. `src/hl-node/tests/set_deployer_fees_115.rs` replays the 144 records with
the number reader and the clock of the node.

`src/hl-node/src/perp_deploy.rs` now decodes `setDeployerFees`. Before, a block
with this action was refused. The node test
`signed_deployer_fees_wait_a_minute_and_survive_restart` sends signed blocks,
checks 13 refusals with unchanged rows, reloads the checkpoint from disk, tests the
interval at 59,999 and 60,000 ms after the restart, and rejects a checkpoint
with a scale or an asset that no action can write.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-set-deployer-fees
python3 -B $p/verify.py
python3 -B $p/mutate.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test set_deployer_fees_115
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- Blocking an asset from growth mode is not part of this packet. The records use
  the target's mode writer `0x448d090` directly. RE-004-action-dispatch-115 found
  a call of it, with mode 1 or 2, in the handler of decided validator votes. The
  node still refuses that vote (`fee_mode_by_vote` in
  `src/hl-node/src/perp_deploy/validator_votes.rs`), so nothing blocks an asset there.
- Where the fee states are read when an order fills was not traced. The local
  node runs no trades on HIP-3 markets.
- The bound of 10,000 entries was read, not run.
- The wire order of duplicate coins is not established. The node refuses a
  block with a duplicate, as for `setOpenInterestCaps`.
- No window is registered, and no progress gate is requested.

Next: the vote that blocks and unblocks growth mode, in `fee_mode_by_vote`.
