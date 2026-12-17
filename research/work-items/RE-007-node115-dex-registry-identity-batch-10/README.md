# RE-007 #3920 · JSON readers of the HIP-3 records, `Hip3State` and the backstop deposits

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: identity-batch-9 left the MessagePack readers of `Hip3State` and
`Hip3BackstopLiquidatorState` and all JSON readers open. What types do they
use? 55 complete FDEs (82,104 bytes) match outside relocation
fields. Results are in [census.json](census.json). Another packet registered 11
of the `rust-core` FDEs first; this one registers the other 44 (78,525 bytes).

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| dex-registry | 18 | 68,034 | 63,650 |
| rust-core | 28 | 10,283 | 9,411 |
| foundation | 8 | 3,312 | 3,075 |
| rust-alloc | 1 | 475 | 420 |
| Total | 55 | 82,104 | 76,556 |

## Findings

| Record | MessagePack | JSON |
|---|---|---|
| `Hip3State` | `0x19dd630`, `0x30d6480`, `0x4ac9920` | `0x1e53280` |
| `Hip3BackstopLiquidatorState` | `0x1c27300`, `0x335c000`, `0x48c3810` | `0x1f4c070` |
| `MainOrHip3::Main` | batch 9 | `0x1e0e260` |
| `Hip3Schema` | batch 9 | `0x1f69af0` |
| `Hip3StarState` | batch 9 | `0x1f96370` |
| `Hip3DeployerFeeState`, `Hip3DeployerFee` | batch 9 | `0x1f4db60`, `0x1f9ba40` |

- A `Hip3State` without `deploy_time` reads as 1970-01-01T00:00:00, taken from a
  constant. `n_reserve_deployments_used`, `disabled_state` and `m` default to 0,
  `Na` and false. `last_settlement_time` is required.
- `user_to_deposit` is an insertion-ordered map stored as a list of pairs, read
  with `deserialize_seq`. The reader returns the map's own type; unwrapping it
  one level later adds a copy that the target does not have.
- The node builds hashbrown 0.15.2 with `inline-more` and `allocator-api2`,
  both default features. Without the first, the table drop stays a call.
  Without the second, the free of a zero-size table is not skipped.
- Both formats of one record match from one definition.

`src/dex-registry` is unchanged; it has no reader for these records yet.

## Attribution

As in identity-batch-9: a record's own name among the equal constants, or a
direct call from a credited reader (6 windows, `called_from`). The JSON reader
of `Hip3Limits` (`0x1f17dc0`) also matches here but was registered earlier as
`foundation`, so it is not counted.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Full comparisons](census.json) with every relocated operand checked.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
p=research/work-items/RE-007-node115-dex-registry-identity-batch-10
export CARGO_TARGET_DIR=$PWD/work/target-dex10
(cd $p/harness && CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked)
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 -B $p/verify.py --rebuild $CARGO_TARGET_DIR/release/deps
```

## Limits

- Two build settings are chosen because they match. `-import-instr-limit=70`
  stands in for the node's ThinLTO import decisions, as in batch 9. The harness
  crate has 64 codegen units: 24 to 256 give the JSON readers, while 16 leaves
  several with a different inlining order.
- `harness/a` is an independent stand-in for the `allocator-api2` crate with
  only what hashbrown imports. `other_tables` in `dex.rs` is harness-only code.
- Equal code does not identify a generic's type arguments.
- Not equal, so not registered: the readers of `MainOrHip3::Hip3` in MessagePack
  (`0x1c31270`) and JSON (`0x1e14ba0`). Both have the right length and differ in
  block order. In them `ss` is optional.
- The list visitor `0x2b55a50` differs only where the linker rewrote a
  thread-local access, which the comparison does not accept. `0x2b52250` has one
  more key copy in our build.
- A second set of JSON readers (`0x3f8b430` to `0x4060ee0`) is open. The
  `identity` gate stays false.
