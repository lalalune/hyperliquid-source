# RE-002 · TCP timing and IP rate table placements

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [comparison](linked-comparison.json) covers four full FDEs
from the [timing](../RE-012-node115-lz4-timing/) and
[rate configuration](../RE-012-node115-rate-config/) probes.
Raw matches increase from 2,035 to 2,063 after seven direct
placements, then to 2,083 of 2,083 after five fields selected
by whole-body trials. All 12 shifted transfers, 36 incorrect
destinations and 2,083 single-bit changes fail. No masks apply
to the final comparison.

The timing hash at 0x4767440 uses the two aligned SipHash constants.
It writes twice to the same 471-byte routine. Of 16 possible
writers only 0x4767140 reproduces the complete timing hash.

The three IP methods each have a 404-byte hash member with one
candidate at 0x4e527a0. Both insertions use the vector from
the [independent inserts](../RE-002-node115-hashbrown-insert-link/).
Three outside functions call a shared 428-byte capacity constructor
and then this hash twice. A fourth calls the hash twice and then
another function. Only the first three qualify as growth candidates.
The replay enumerates all six assignments of their unique GOT slots.
One assignment reproduces all three caller hashes.

| Caller | Slot | Growth routine | Compiler length | Target length |
| --- | --- | --- | ---: | ---: |
| 0x4ef76e0 | 0x64eb9f8 | 0x4efdc20 | 1,707 | 1,341 |
| 0x4ef7fb0 | 0x64eba08 | 0x4efc300 | 1,666 | 1,296 |
| 0x4ef8bb0 | 0x64eba28 | 0x4ef9b70 | 1,677 | 1,306 |

The growth lengths differ in this build. The original negative
results remain intact. The [codec comparison](../RE-002-node115-hashbrown-codec-reserve-link/)
covers the middle helper independently. This count excludes all
helpers. Trial selection uses this target's digest and gives no
whole-library or complete ELF guarantee.

## Offline replay

Use Linux x86-64 with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and pyelftools 0.33. Repeat with two independent build directories.
The [offline log](offline.log) records both comparisons. Neither
binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-transport-inserts-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/transport-table.XXXXXXXX")
git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
P=research/work-items/RE-012-node115-rate-config
cargo +1.95.0 build --manifest-path "$P/Cargo.toml" --offline --locked --release --bin rate-config -j 2
L=research/work-items/RE-012-node115-lz4-timing
cargo +1.95.0 rustc --manifest-path "$L/Cargo.toml" --offline --locked --release -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/release/deps"
```
