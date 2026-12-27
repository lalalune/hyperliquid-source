# RE-012-i11360-nv-state-histories-w1

Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope

Direct `tools/x86_115.py` interpretation of the three `#115` `.text` FDEs that
maintain the historical `StakeRow + 0x30` (`l1_validators.members`) and
`S + 0xed8` (`jailed_signers`) snapshots read by `nv_state` (`0x2cbfd10` /
`0x4dfe6d0` / `0x5b2aa70`):

- `0x420b900` (`0x420b900..0x420b9be`, 190 B): `JailedSignersTracker::record_snapshot`
  called at hardfork restore (`0x3c12946`, right after `restore_jailed_signers`
  at `0x3c1292b` and anchor store `S+0xef8 = round` at `0x3c12936`). Clones
  `S+0xf08` via `0x3926e50`, inserts `(round, clone)` into `S+0xed8` via
  `0x3ce1720`, drops any replaced value via `0x392ea10`, and evicts oldest
  entries via `0x3ceb040` while `len > n_keep` (`S+0xf20`).
- `0x420bba0` (`0x420bba0..0x420bdc0`, 544 B): `JailedSignersTracker::tick`
  called at end-of-block (`0x3c3fb29`, before stake snapshot `0x3c3fc80`).
  Captures when `history.is_empty()` or
  `round >= last_round.saturating_add(interval)` (`0x420bcdf..0x420bcf4`,
  `S+0xf00`), then inserts and evicts while `len > n_keep` (`S+0xf20`).
  An exhaustive `.text` scan of `0x3ce1720` callers confirms only `0x420b900`
  and `0x420bba0` insert into `S+0xed8`.
- `0x420b9c0` (`0x420b9c0..0x420bb9c`, 476 B): `EpochTracker::record_snapshot`
  called at hardfork restore (`0x3c12923`) and end-of-block (`0x3c3fc80`).
  Clones `S+0xdb8` (`l1_validators.members`) via `0x391c6a0` into
  `StakeRow + 0x30`, inserts `(round, row)` into `S+0xdd0` via `0x3cdba10`, and
  evicts oldest rows via `0x3ceb5a0` while `len > n_keep`.

## A state without jailed rows

`0x420b900` has one caller, `0x3c12946`, and `0x420bba0` has one, `0x3c3fb29`. Every hardfork therefore starts with a row
at its first round (`S+0xef8` = `S+0x30`), before the first block can add one. `hl-node` can hold a state without the
history: files from before the section existed, and states that were set up by hand. `nv_state` reads the live set at the
first round for these. The first block then wrote its own row, which ended this reading, and a restarted node found no
row for the first round: `ProposerLookup(MissingHistory)`. `EpochTracker::fill_jailed_start` now writes the row of the
first round before the actions of that block. The set of an older file is the one at that block, not at the hardfork,
which nothing in the file records.

## Verification

- `python3 -B research/work-items/RE-012-i11360-nv-state-histories-w1/verify.py --self-test`
  replays all 15 vectors against `#115` `.text` and verifies all 6 single-byte
  `.text` negative controls change outputs or halt.
- `python3 -B -m unittest tests.test_nv_state_histories_115 -v` checks
  `MANIFEST.sha256` and runs `verify.py --self-test`.
- `cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test nv_state_histories_115`
  replays all 15 vectors against `hl_node::epochs::EpochTracker` and tests
  end-to-end `nv_state` historical isolation across mutations and checkpoint
  reloads.
