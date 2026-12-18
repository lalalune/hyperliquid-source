# RE-002. Rust drop glue for native_tls::Error

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One complete rust-core window at `0x2c954f0..0x2c9568c` corresponds to the
destructor slot of the 40-byte error table at `0x644e7f8`. The
[compiler body](bodies.bin) matches 398 of 412 bytes directly and 396 of
396 outside four relocation fields. The source retains the compiler's
zero fields. This is a relocation-qualified match. No literal credit,
whole-program identity or gate follows.

## Observations

The [Rust probe](probe.rs) makes a public error-trait conversion using
native-tls 0.2.14, openssl 0.10.73 and tikv-jemallocator 0.6.0 from the
locked Wave 20 A thinlto_sv1 harness. The [64 profiles](profiles.tsv) vary
the included error receivers, codegen units and optimization level.
The compiler emits the main 412-byte destructor in eight builds, a
419-byte variant in 24, 224 bytes in 24 and 173 bytes in eight.
[Replay](rebuild.py) compiles all profiles before reading the node.
Independent dependency roots agree on the resulting object manifests.

[Records](records.json) retain the complete selected compiler output
hashes and both direct and qualified comparisons. The two-unit build at
opt-level three supplies the new window. In the four-unit build the
419-byte version agrees outside its fields with previously registered
siblings at `0x14c4a90` and `0x1740d70`. Cross-comparisons preserve the
length failures. Existing sibling and helper windows retain their owners.

The three native Error and Display table pairs agree on receiver size
and alignment, Debug at `0x475bee0`, Display at `0x475c0c0`, and the same
TypeId bytes. Source, cause, type_id, description and provide methods
match the probe outside their recorded fields. The compiler's TypeId
constant `412f35f104e328b15bec85faef959ffc` differs from the node's
`1009f6d3d5b6c3415befcb2d1a327632` in memory order. This precludes
an exact version or original build claim.

At offsets 84, 271 and 398 the new window uses the jemalloc sdallocx
slot `0x64df4a0` with relative addend `0x635de30`. The tail jump field
at 247 reaches `0x2c96c90`, which is also the drop slot for the
`std::io::Error` descriptor reached through both source and cause.
In the local codegen unit, the same-named helper is 173 bytes. A second
unit has the qualifying 209-byte helper. This is cross-unit evidence
only. The original in-unit call graph has not been recovered.

The nested OpenSSL ErrorStack descriptor at `0x644e678` selects the
175-byte destructor at `0x2c98db0`. For the sibling table at `0x640e648`,
source and cause point to distinct descriptor pairs. Replay checks both
routes separately and the two 203-byte OpenSSL destructors. The
[offline log](offline.log) retains the length rejections. Flipping each
of the 412 bytes must change the compiler hash. Only the 16 field
bytes can escape the relocation-qualified check.

## Offline replay

Linux x86-64 with rustc 1.95.0 and pyelftools 0.33. Use fresh build
directories for independent repeats. Neither the probe nor node runs.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-native-tls-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/native-tls-drop.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
