# RE-002 · TCP registry key hashing, entry and growth

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The eight partial FDEs in the 0x4760000 range of the
[registry-keys evidence](../RE-012-node115-registry-keys/)
improve from 4,505 of 4,736 raw bytes to equality at all 4,736
positions. The existing 182-byte exact cleanup at 0x4763690
serves as a reference and receives no new credit.

The [replay](rebuild.py) verifies each complete compiler section,
including its zero relocation fields, against the original locked
probe and the pinned registry. Each displacement uses the compiler
relocation type, offset and addend with the proposed destination.
The 41 direct placements bring the count to 4,660. The other 19
fields use repeated-symbol constraints and whole-body digest
trials. The [comparison](linked-comparison.json) includes every
trial, the imported functions, vector locations and the two
constants verified against the disjoint
[capacity methods](../RE-002-node115-hashbrown-thinlto-capacity-link/).

Two 150-byte callbacks begin with identical unrelocated sections.
The mixed Arc drop slots select the callback at 0x47634e0. The
single repeated slot selects the one at 0x4763580. The compiler
sections of the 1,666- and 1,707-byte resize methods refer to
the same respective callbacks. Fourteen intra-group references
cross-check the chosen symbols, including the 406-byte hash
shared by both entry and growth paths. Its three calls select
0x4767140 among 16 possible writers.

All 60 shifted fields, 157 alternate destinations and 4,736
single-bit changes fail. The result covers code after static
placement with no masks. Whole-body trial selection depends
on this ELF. Other callers, the writer body, imported libraries
and whole-node reproduction remain separate questions.

## Offline replay

Use Linux x86-64 with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and pyelftools 0.33. Repeat with two independent build directories.
The [offline log](offline.log) records both comparisons. Neither
binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-tcp-keys-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/transport-table.XXXXXXXX")
git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
R=research/work-items/RE-012-node115-tcp-reports
cargo +1.95.0 build --manifest-path "$R/Cargo.toml" --release --offline --locked -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/release/deps"
```
