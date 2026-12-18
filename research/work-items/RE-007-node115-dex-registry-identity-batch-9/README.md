# RE-007 #3920 · MessagePack readers of the HIP-3 records

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which field types and defaults do the state readers of `MainOrHip3`
and its HIP-3 records use? 253 complete FDEs (282,826 bytes) match outside
relocation fields. Results are in [census.json](census.json).

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| dex-registry | 34 | 131,089 | 123,711 |
| vendored-crates | 48 | 80,303 | 76,293 |
| foundation | 50 | 27,066 | 24,966 |
| rust-alloc | 52 | 25,655 | 23,543 |
| rust-core | 69 | 18,713 | 16,574 |
| Total | 253 | 282,826 | 265,087 |

Other packets registered some of these FDEs first, among them the
`Hip3Limits` readers. Those stay under their packets; this one registers only
the rest, including 23 `dex-registry` FDEs (96,968 bytes).

## Findings

| Record | Reader | Fields as decoded |
|---|---|---|
| `MainOrHip3::Main` | `0x1a568d0` | `asset_to_recent_oi`, `override_max_oi_per_second`, `reset_recent_oi_bucket_guard`, `assets_at_open_interest_cap` |
| `Hip3Schema` | `0x1af49d0` | two strings, `deployer` behind a newtype, two optional users, `asset_to_oi_cap` and `sub_deployers` empty when missing |
| `Hip3Limits` | `0x1b71080` | five `u64` and one `usize`; `daily_px_range` is never zero, so a stored 0 is an error |
| `Hip3StarState` | `0x193bac0` | `as` (user to optional approval) and `mes` (`u64` to `u64`), each empty when missing |
| `Hip3ApprovedUserState` | `0x1aeb300` | `r` and `b`, each false when missing |
| `Hip3DeployerFeeState` | `0x1c369b0` | `df` is required, `lct` is an optional time |
| `Hip3DeployerFee` | `0x18e3840` | `fs: f64`, `gm` one of `enabled`, `disabled`, `blocked` |

- `Hip3` holds its schema in a `Box`. With the schema inline, the reader of
  `Main` has the right length but a stack frame of 0x728 bytes instead of 0x538.
- A user listed twice in `as` is an error ("duplicate key").

`src/dex-registry` is unchanged. It still keeps `hip3_backstop_liquidator_state`,
`ss` and `df` as raw bytes; the types above are what a typed version needs.

## Attribution

`census.py` of RE-008-alt-state-decoders credits a reader when one of the
record's own names is among its equal constants. 22 windows here carry a second
kind of evidence, stored as `called_from`: a credited reader calls that exact
address where our build calls the same symbol. Only readers generated for a
`dex` record can be credited this way. All other matches are dependencies.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Full comparisons](census.json) with every relocated operand checked.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
p=research/work-items/RE-007-node115-dex-registry-identity-batch-9
export CARGO_TARGET_DIR=$PWD/work/target-dex9
(cd $p/harness && CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked)
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 -B $p/verify.py --rebuild $CARGO_TARGET_DIR/release/deps
```

## Limits

- `-import-instr-limit=70` stands in for the ThinLTO import decisions of the
  full node build. It was chosen because it matches: 45 to 70 give the
  `Hip3Schema` and `Hip3StarState` readers, and 78 to 100 do not. Below the
  limit LLVM leaves `BTreeMap::drop` as a call, as the target does.
- The harness is the one of RE-008-alt-epoch-records with the `dex` module
  added, so windows of other records can appear among the dependencies.
- Equal code does not identify a generic's type arguments. `StarAction`,
  `Hip3Deployer`, `PairMap` and the variant order of unmatched code are ours.
- Built but not equal, so not registered: the readers of `Hip3State`
  (`0x19dd630`, right length, two register clears swapped), of
  `MainOrHip3::Hip3` (`0x1c31270`) and of `Hip3BackstopLiquidatorState`
  (`0x1c27300`), and the list visitors `0x2b52250` and `0x2b55a50`. Their
  defaults in the harness are therefore unproven.
- The JSON readers of these records are open. The `identity` gate stays false.
- Registry shard (review finding dex9-6): all 192 rows, including the dependency and foundation rows, are stored
  in `research/byte-windows/fp-dex-registry.json`. The shard file is storage only: `tools/byte_progress.py`
  concatenates every listed shard and sums each component by the row `component` field, leaving out rows with
  a `dependency` tag. The rows were not moved because several pinned audit files name this shard.
- Follow-up records: [callee correspondence](../RE-007-node115-dex-registry-batch9-callees/README.md) (dex9-4),
  [second-host rebuild](../RE-007-node115-dex-registry-batch9-rebuild/README.md) (dex9-7),
  [placeholder bytes](../RE-007-node115-dex-registry-batch9-placeholder-bytes/README.md) (dex9-5).
