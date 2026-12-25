# RE-008 #3928: what the staking work at the end of a block does, and the same in `hl-node`

- Component: `staking` (issue #3928). Code: `src/node115-staking/src/end_block.rs` and `src/hl-node/src/staking_rewards.rs`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Its bytes were interpreted as data. The target was not run.
- Question: in which order does `0x3c3f780` stage, pay, record and decay, and do blocks of `hl-node` leave the same state?

The parts were compared one by one before (see [distribution](../RE-008-i3928-reward-distribution-emulation/README.md),
[delegation](../RE-008-i3928-reward-delegation-emulation/README.md), [rate](../RE-008-node115-reward-rate-emulation/README.md) and
[epochs](../RE-010-i3929-stake-epochs/README.md)). Blocks of `hl-node` only kept the epochs, and paid no rewards.

## Observed in the target

`emulate.py` interprets `0x3c3f780..0x3c403f7` from its entry with all callees that hold state, over 25 sequences of blocks on one
state each (107 blocks). [`vectors.tsv`](vectors.tsv) has the state before each sequence and after each block.

| Order | Call | When | What it leaves |
| --- | --- | --- | --- |
| 1 | `0x422c320` | always, with a flag from `+0x2b8`/`+0x2c0` | Rewards move from the reserve `+0x88` to `+0x208` |
| 2 | `0x422abf0` | always, with a flag from `+0x2c8`/`+0x2d0` | The staged rewards are paid and delegated at once |
| 3 | `0x420bba0` | always | A row of jailed signers, if one is due |
| 4 | `0x420b9c0` | if a row is due | A row of stakes |
| 5 | `0x3be6f50`, `0x3d6c410` | always; with an epoch | Signers retired before the epoch are forgotten |
| 6 | `0x422a630` | always, with a flag from `+0x2a8`/`+0x2b0` | Epoch stakes move towards the current ones |

- A flag is set if the time divided by the period is above the last such value (`seta` at `0x3c3f8e5`, `0x3c3fa9b`, `0x3c402e7`).
  The last value then moves. A clock that goes back sets no flag.
- A new row has the stakes after the rewards of its block, and before its decay (`decay_after_row`).
- A stage and a distribution in one block pay what that stage added (`staged_and_stage_together`).
- The rate uses the current stake of the epoch row, and each reward its least stake. Without a decay the least stake is 0, and so is
  each reward (`from_start`).
- A distribution without an epoch drops the staged rewards. They do not go back to the reserve (`staged_without_epoch`, `0x422ad46`).
- The output has the results of 1 and 2. A step that is not due gives the word `0x8000000000000002`, which `0x3c3f780` turns into
  `0x8000000000000001`, the word for "no epoch" (`0x3c3f93d`, `0x3c3fad9`).

**The supply.** `r8`/`r9` hold what `0x22ed92d` finds for the key at `+0x88` in the map at `+0x590`
([input](../RE-008-node115-staking-crate-map/epoch-rate-input/README.md)). The spot state starts at `+0x80`, so this is its
`native_token` and `token_to_max_supply`, as in the [fee selection](../RE-012-i11358-daily-fee-tiers/README.md). That names the value
which the older packets call the reference supply. This is an inference from the offsets.

## In `hl-node`

`RewardCycle` has the periods, the reserve and the staged rewards. After the actions of a block `staking_rewards::end_block` does the
steps in this order. An error or a refused block leaves the state as it was. The cycle is a new last section of `ledgers.bin`, so a
state without it keeps its bytes and its root. While all periods are 0, nothing is paid.

`tests/staking_rewards.rs` runs all 25 sequences as blocks of an engine. In the middle it stores a checkpoint, opens a copy, and goes
on with both. The state after each block is that of the target, and both engines have the same root. The sum of free, delegated and
staged stake and the reserve stays the same, except for the dropped rewards above. `tests/end_block_115.rs` compares the crate alone,
with the two results and the rows of jailed signers.

## Limits

- The clock, the metrics, the allocator and `memcmp`/`memmove` are stand-ins. The lists of protected owners are empty in the
  emulation. The engine uses the lists of its chain, which have none of the owners here.
- The periods, the reserve, the balances and the rounds are fixtures. The periods of the real chain are part of its state and were
  not read. No sequence comes from a captured block.
- Maps have few rows, so their tree forms do not occur here. The packets on single functions cover some of them.
- `hl-node` does not keep the rows of jailed signers, and nothing in it reads them.
- A block without a payload has no time, and pays nothing. #115 has no such block.
- #115 divides by the periods. A period of 0 is a fault there, and turns the step off here.
- An overflow of the stake of a validator is only logged in #115 and keeps the old stake. The engine does the same here, but still
  refuses a `tokenDelegate` that does this.
- No byte window and no gate.

## Reproduce

From the repository root, with Python 3.12 and Rust 1.95.0.

```sh
p=research/work-items/RE-008-i3928-staking-end-block-emulation
python3 -B $p/emulate.py    # derives vectors.tsv again, compares it, and runs 8 byte controls
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test end_block_115
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test staking_rewards
bash $p/mutants.sh          # 6 changes of the reconstruction, which the engine test must refuse
(cd $p && sha256sum -c MANIFEST.sha256)
```

[`offline.log`](offline.log) has the output. `emulate.py` loads the harnesses of the delegation and
[weights](../RE-008-i3928-signer-weights-emulation/README.md) packets.
