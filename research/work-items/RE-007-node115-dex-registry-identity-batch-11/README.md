# RE-007 #3920 · Second copies of the HIP-3 readers

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: identity-batch-10 left a second set of JSON readers open
(`0x3f8b430` to `0x4060ee0`). They have the same types as the first set, but
drop their errors differently. What makes the difference? Ten complete FDEs
(30,157 bytes) now match outside relocation fields. Results are in
[census.json](census.json).

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| dex-registry | 7 | 29,638 | 27,599 |
| rust-core | 3 | 519 | 447 |
| Total | 10 | 30,157 | 28,046 |

## Findings

| Record | Format | Address |
|---|---|---|
| `MainOrHip3::Hip3` | MessagePack | `0x33900c0` |
| `Hip3StarState` | MessagePack | `0x3205ae0` |
| `Hip3State` | JSON | `0x401ddd0` |
| `Hip3BackstopLiquidatorState` | JSON | `0x40a08a0` |
| `Hip3DeployerFeeState`, `Hip3DeployerFee` | JSON | `0x40d9a10`, `0x40b0d80` |
| `GrowthMode` | JSON | `0x3c41550` |

- In this area of the node the drop of `io::Error` takes the error by value.
  That needs a second user of the drop in the codegen unit of `Deserializer`,
  as [RE-002-node115-elf-json-struct-readers](../RE-002-node115-elf-json-struct-readers/)
  found. `KeepDrop` in `harness/l/src/lib.rs` is such a user. It is harness-only
  code.
- No record type changed from batch 10. Both copies come from one definition.
- The default ThinLTO import limit gives these windows. Batch 10 needed
  `-import-instr-limit=70`; here 70 loses both MessagePack readers.
- `0x33900c0` is the first copy of the `Hip3` variant to match. It confirms the
  field list, order and defaults in `harness/l/src/dex.rs`, with `ss` optional.

`src/dex-registry` is unchanged; it has no reader for these records yet.

## Attribution

A record's own name among the equal constants, or a direct call from a credited
reader (`called_from`), as in batch 10. Library code is kept only under the
second condition. This is stricter than before: 14 generic drop and reader
bodies that fit, some at several addresses, are left out.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Full comparisons](census.json) with every relocated operand checked.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
p=research/work-items/RE-007-node115-dex-registry-identity-batch-11
export CARGO_TARGET_DIR=$PWD/work/target-dex11
(cd $p/harness && CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked)
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 -B $p/verify.py --rebuild $CARGO_TARGET_DIR/release/deps
```

## Limits

- The harness has 64 codegen units; 16 gives the same seven readers.
- Equal code does not identify a generic's type arguments.
- Still open in the second JSON set: `MainOrHip3::Main` (`0x3f8b430`, 6,946 B;
  ours 7,052, or 6,944 with 16 units), `MainOrHip3::Hip3` (`0x3fac2d0`, 8,972 B;
  ours 8,889) and `Hip3Schema` (`0x3ffbbf0`, 8,676 B; ours 9,378). Import limits
  from 80 to 130 do not change these lengths.
- The `identity` gate stays false.
