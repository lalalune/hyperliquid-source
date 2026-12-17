# RE-007 #3920 · Second copies of `Hip3Schema`, `Hip3StarState`, `MainOrHip3` readers & drop glue

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: identity-batch-11 left `MainOrHip3::Main` JSON (`0x3f8b430`, 6,946 B),
`Hip3StarState` JSON (`0x3fe7d10`, 4,309 B), and the second MessagePack readers for
`Hip3Schema` (`0x339a0a0`, 12,255 B) and `MainOrHip3` (`0x30fef80`, 10,103 B) open,
along with their `visit_seq` and `drop_in_place` helpers. Fifteen complete FDEs
(41,070 bytes; 38,372 raw-equal) now match outside relocation fields with every
relocated operand checked. Results are in [census.json](census.json).

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| `dex-registry` | 7 | 37,354 | 35,086 |
| `rust-core` (`foundation`) | 8 | 3,716 | 3,286 |
| Total | 15 | 41,070 | 38,372 |

## Findings

| Record / Helper | Format | Address | Bytes |
|---|---|---|---:|
| `MainOrHip3` `rmp_serde::any_inner` | MessagePack | `0x30fef80` | 10,103 |
| `Hip3Schema` `rmp_serde::any_inner` | MessagePack | `0x339a0a0` | 12,255 |
| `MainOrHip3::Main` `serde_json::VariantAccess` | JSON | `0x3f8b430` | 6,946 |
| `Hip3StarState` `serde_json::deserialize_struct` | JSON | `0x3fe7d10` | 4,309 |
| `Hip3Schema` `visit_seq` | MessagePack/JSON | `0x2f815f0` | 1,897 |
| `MainOrHip3` `visit_seq` | MessagePack/JSON | `0x2fed1c0` | 1,165 |
| `Hip3StarState` `visit_seq` | MessagePack/JSON | `0x2f85bf0` | 679 |
| `drop_in_place::<Hip3Schema/MainOrHip3/Hip3StarState/Result>` | `rust-core` | `0x30257c0`, `0x3025900`, `0x30263b0`, `0x3d09760`, `0x3f28bf0`, `0x3f38460`, `0x3f385a0`, `0x3f38f10` | 3,716 |

- Exposing `Rows<K, V>` at module scope and adding unwinding/by-value map/set consumers
  (`each_row`, `walk_users`, `second_rows`) in `harness/l/src/{dex,lib}.rs` reproduces
  the second-copy `L1Map` visitor and `drop_in_place` calling conventions (`0x3f8b430`
  reaches exact 6,946 B).
- `src/dex-registry` is unchanged; no gate changes (`identity` stays `false`).

## Attribution

A record's own name among equal constants, or a direct call from a credited reader
(`called_from`) to that exact address for the same symbol. Library `drop_in_place`
helpers are credited only where a credited reader directly calls that address.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64 (empty `CARGO_HOME`, 0 `crates.io` deps).
- Proof of change: [Full comparisons](census.json) with every relocated operand checked.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
p=research/work-items/RE-007-node115-dex-registry-identity-batch-12
export CARGO_TARGET_DIR=$PWD/work/target-dex12
(cd $p/harness && CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked)
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 -B $p/verify.py --rebuild $CARGO_TARGET_DIR/release/deps
```

## Limits

- Equal code does not identify a generic's type arguments; `harness/` uses layout-equivalent
  stand-in definitions for `L1Map` / `User` / `Hip3*` records.
- The `identity` gate stays `false`.
