# RE-005 | Fixed octet array shortfall and bulk cursor

Serialization, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8c1c9b16842eed170220597859ff668e45cbe9eb.

## Evidence

Change types: non-ui
Proof of change: The base reported one missing byte for both empty payloads.
The complete FDEs in static.log at ELF VAs [0x5821430,0x58214a3)
and [0x58214b0,0x582153d) subtract remaining from 32 and 2048 at
0x582146b and 0x58214f4. They store the difference at output +16
with error code zero and return before changing pointer or remaining.
Mode 1 charges the full width first. Overflow skips the store, excess
retains it and both report code 2. Success uses two SIMD loads or
memcpy (0x582152e via relocation 0x64df508).

Caller 0x4e182ed selects the first leaf. Calls at 0x5968872 and 0x596888a
select 0x5821340 twice before 0x59688a2 selects the second leaf.
The tag check at 0x59688a7 forwards the error area including the deficit.
Accordingly the test uses two usize fields on x86-64 and a fixed array.
See also RE-005-bulk-record-decoder-115 and RE-001-node115-checked-read32.

Test results: 24/24 debug and 24/24 release. The new tests cover 32 + 2048
short lengths, exact and trailing input, overflow, limit precedence and
invalid bool. All 2050 bulk inputs compare remaining bytes and charge
with node115-bulk-record-decoder, including the nonminimal first prefix.
Runtime logs: before.log and after.log (project path redacted), static.log.
Only independent Rust ran.

## Reproduce

From root with tools in static.log and locked dependencies. For before.log
add only tests/fixed_octet_shortfall.rs to the base crate and run the first test command.

```sh
bash research/work-items/RE-005-node115-bincode-fork-codec/fixed-octet-shortfall/static.sh
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --test fixed_octet_shortfall
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
cargo test --offline --locked --release --manifest-path src/bincode-fork/Cargo.toml
```

## Limits

src/bincode-fork/src/de.rs generalizes the two observed widths to [u8; N].
Other widths and stream behavior remain inferred. No native output layout,
compiled comparison, masks or gate claimed. Both leaf addresses already have
registry entries. Next check malformed first and second field prefixes
against the two calls to 0x5821340 and the wrapper's error propagation.
