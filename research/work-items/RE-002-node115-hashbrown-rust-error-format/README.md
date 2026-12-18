# RE-002. Rust secp256k1 diagnostic methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The Error table at 0x63f9510 has a separate Display table at 0x63f94f0.
Its source and cause methods point to a second Error table at 0x63f8ee0.
This packet compares only diagnostic formatting and trait dispatch.

| Start | Method | Bytes | Raw equal | PC32 fields |
| --- | --- | ---: | ---: | ---: |
| 0x14c5850 | core Error::cause | 21 | 17 | 1 |
| 0x14ca720 | secp256k1 Error::source | 21 | 17 | 1 |
| 0x5c4de90 | secp256k1 Error Display::fmt | 318 | 266 | 13 |

The [archive](bodies.bin) contains unchanged whole compiler sections
with explicit relocation records. All 300 bytes outside the 15 fields
agree. All 60 bytes inside them differ. No FDE is a full raw match.

## Evidence

The [probe](probe.rs) converts an error reference into a trait object.
The [verifier](rebuild.py) follows absolute relocation entries in both
compiler tables to locate each symbol. It checks the complete method
extents, native FDEs, both table layouts and their Display pointers.
The outer receiver has size 8 and alignment 4. Both 21-byte methods
select the field at offset 4 for discriminant 10 and return a null
data pointer otherwise. Each compiler method references a child
descriptor with size and alignment 4. Both target references lead to
0x63f8ee0, whose Debug method prints the string `InvalidParityValue`.
The target Error::source and Error::cause use the same compiled
instructions apart from their relative displacements.

The formatter uses a twelve-entry relative jump table at 0x944e18.
Compiler relocation addends determine the expected case offsets.
All twelve target offsets, length immediates and diagnostic strings
agree with the compiled arms. The [records](records.json) retain the
strings, per-case offsets, field destinations and complete comparisons.
Shifted strings and changed opcodes fail. Every one of the 480 possible
single-bit changes inside the 15 fields still passes masked comparison
and fails the destination check.

An earlier label for the child Debug method 0x14cd250 referred to a
regex-automata Debug implementation with a similar layout. Its native
Error table and the label string here support the InvalidParityValue
role. The comparison changes no existing owner or sibling credit.

## Version controls and limits

Native paths at 0x430dda and 0x44f9f7 identify secp256k1 0.30.0
and 0.29.0 respectively for src/context.rs. They do not distinguish
these diagnostic methods. The [locked sv2 harness](../RE-002-node115-thinlto-std-vendor-census/sv2/)
supplies both releases and 0.31.1. Replay checks the source paths in
Cargo dependency files and the [object hashes](objects.json). All
three builds yield identical bytes for the three methods. The archive
uses the 0.30.0 compiler sections once. The outer and child TypeIds
differ from their native equivalents in all three trials. The exact
original crate version, other sibling relocations and link layout
remain open.

## Offline replay

Use Linux x86-64, rustc 1.95.0 and Python 3.14 with pyelftools 0.33.
Repeat with a second fresh build directory. The [log](offline.log)
compares two retained roots. The probe and the captured node are
never executed.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-rust-error-format
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2
mkdir -p work
build=$(mktemp -d "$PWD/work/error-fmt.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
