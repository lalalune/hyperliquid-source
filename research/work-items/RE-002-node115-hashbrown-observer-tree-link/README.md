# RE-002 · Observer BTreeMap insert paths

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This follows the [timing-table destructor](../RE-002-node115-hashbrown-timing-growth-link/)
into the [bucket-run observer table](../RE-001-node115-foundation-bucket-run/).
The table here uses BTreeMap. Eleven functions keep their
rust-alloc attribution and four pair destructors keep rust-core.
No first-party timed wrapper or observer constructor is counted.

The [replay](rebuild.py) checks the original members and
relocations in two fresh builds. It reconstructs the ten
previous partial placements and rejected hypotheses from
[the peer comparison](../RE-002-i3929-sysroot-peer-relocations/).
Those placements had already supplied 908 additional equal
bytes across the compiler archive, leaving 788 differences.

| Compiler method | FDEs | Unlinked equal | Direct equal | Linked equal |
| --- | ---: | ---: | ---: | ---: |
| Entry::or_insert_with | 3 | 1,109 | 1,217 | 1,233 |
| Inlined entry insertion | 1 | 673 | 735 | 753 |
| VacantEntry::insert_entry | 3 | 1,363 | 1,482 | 1,530 |
| Handle::insert_recursing | 4 | 16,199 | 17,188 | 17,492 |
| Pair destruction | 4 | 128 | 144 | 160 |
| Total | 15 | 19,472 | 20,766 | 21,168 |

The four lookup starts, four independently verified Display
bodies, four splits and four pair destructors have a common
address order. Three non-inlined entries use the three remaining
insertion methods in order. Nearest cleanup candidates to the
insertion and pair methods are chosen from both stream variants,
including the [188-byte form](../RE-002-node115-hashbrown-observer-cleanup-link/).
Five independently checked constructor stores anchor the
external observer slot.

For each split, ten matching diagnostic strings and ten matching
locations yield 100 combinations. Each combination takes
the nearest copy of the other matching strings or locations
within its respective section. Source paths, lines and columns
must agree with the compiler. The four other insertion paths
each have eleven candidate locations. Exactly one full-body
digest survives per function. The [report](linked-comparison.json)
retains all trials. Selection uses target hashes and never
copies measured relocation bytes into the reconstruction.

The comparison places all 428 fields, rejects 1,810 alternate
destinations and 21,168 one-bit mutations and compares every
byte without masks. This verifies these placements only.
Whole-library identity and first-party code remain outside it.

## Offline replay

Use Rust 1.95.0, Python 3.14, Capstone 5.0.7 and pyelftools 0.33.
Repeat this block in two independent directories. The [offline
log](offline.log) records both runs. The local library path
changes crate metadata and whole-object hashes. The compiler
sections, references and complete linked comparisons reproduce.
No probe or captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-observer-tree-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/observer.XXXXXXXX")
base=d27d6fa9fd02259048b56994b9d67cc6263ff55c
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
P=research/work-items/RE-012-node115-tcp-reports
G=research/work-items/RE-001-node115-foundation-bucket-run
O=research/work-items/RE-001-node115-foundation-occurrences
mkdir -p "$tmp/input"
git archive "$base" src "$P" "$G" "$O" | tar -C "$tmp/input" -xf -
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
for project in "$P" "$O"; do
  cargo +1.95.0 build --manifest-path "$tmp/input/$project/Cargo.toml" --release --offline --locked -j 2
done
deps="$tmp/build/release/deps"
(cd "$tmp/input" && bash "$G/build.sh" "$tmp/buckets" "$deps" "$deps")
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/buckets"
```
