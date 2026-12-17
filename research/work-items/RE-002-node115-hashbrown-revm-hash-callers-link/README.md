# RE-002 · REVM table key hashing and the Nibbles callback

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Eight 106-byte BuildHasher methods use one compiler template from
the [REVM harness](../RE-002-node115-revm-alloy-wave18-census/).
One 127-byte Nibbles method in the same object reproduces the
[chrono and uint census](../RE-002-node115-chrono-uint-wave18-census/)
body at 0x143ad10. Both builds use nybbles 0.4.8. The two
monomorphized names differ. The replay retains both names and
checks every compiler byte and relocation against the census.

The [comparison](linked-comparison.json) starts with 928 raw
matches. Six earlier [partial placements](../RE-002-i3929-vendor-peer-relocations/)
raise that to 951. The new comparison matches 975 of 975 bytes
without masks. The already exact copy at 0x144d3d0 adds no credit.

The [FoldHash seed references](../RE-002-node115-hashbrown-seed-link/)
bind the global storage to slot 0x64dfa78. All eight independently
[linked array hash methods](../RE-002-node115-hashbrown-revm-array-link/)
use 0x64dfa80 for the long input routine. Four exact Nibbles
copies confirm the same slot.

Each 106-byte template has one call left. The 13 possible callees
comprise those eight array methods and five normalized Nibbles
matches. The replay retains 104 complete candidate hashes. Exactly
one per caller agrees with the target. Four use the Nibbles
template. The other four require explicit substitutions.

| Caller | Array hash | Probe width |
| --- | --- | ---: |
| 0x24b6e30 | 0x24b7080 | 4 |
| 0x24b6ea0 | 0x24b6f80 | 32 |
| 0x24b6f10 | 0x24b7000 | 20 |
| 0x46ef2f0 | 0x46ef360 | 4 |

These widths refer to the independently compiled arrays.
The original private key types remain unknown. The test rejects
17 shifted fields, 105 incorrect destinations and 975 single-bit
changes. Placement uses whole-body digest trials. No inference
about the rest of the binary follows from these nine matches.

## Offline replay

Use Linux x86-64 with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and pyelftools 0.33. Repeat with two independent build directories.
The [offline log](offline.log) records both comparisons. Neither
binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-revm-hash-callers-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/transport-table.XXXXXXXX")
git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
P=research/work-items/RE-002-node115-revm-alloy-wave18-census/harness
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
  --manifest-path "$P/Cargo.toml" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/$target/release/deps"
```
