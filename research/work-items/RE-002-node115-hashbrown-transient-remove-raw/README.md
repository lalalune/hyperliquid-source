# RE-002. Hashbrown removal under the EVM transient slot caller

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [RE-011 inner removal evidence](../RE-011-node115-transient-rollback-branches/inner-remove-i3918/)
already reconstructed this operation and demonstrated exact bytes. This
cross-check preserves that EVM ownership and compares its current physical
crate and a separate ThinLTO monomorphization. It proposes one interval
under evm with vendored-crates attribution, no first-party credit.
The [records](records.json) identify the independent input trees and
symbols, as well as the earlier manifest.

- The compiler's full remove_hashed symbol in the physical crate
  (hashbrown 0.17.2) is 348 bytes. The [body](bodies.bin) is this
  compiler section without edits. Both fresh release builds reproduce
  the two compiler hex samples in the earlier log.
- A separate RawTable::remove_entry monomorphization from the
  [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
  thinlto_w3_matrix harness has identical code. Its lockfile contains
  several versions of hashbrown. This agreement does not prove
  a unique original version.
- Both complete STT_FUNC sections have zero relocations. They equal
  the complete 0x5be1140..0x5be129c FDE without normalization,
  SHA-256 `1983d812acbbf699b66095f36641458c32480142b4731f055eaa89eb0550185d`.
  All 2,784 individual bit changes and two extent changes fail.
  The independent call instruction at 0x5be33ca in the 0x5be3340
  FDE corroborates the use from the zero-old-value branch.

## Offline proof

The [rebuild](rebuild.py) consumes two actual compiler objects before
reading the previous outputs or the node. The [log](offline.log) records
two disjoint pairs. No captured code or test executable is run. Use
Linux x86-64 with Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. Repeat these commands with fresh directories for each pass.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-transient-remove-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/inner-erase.XXXXXXXX")
base=1d7cfad9603a480475ce2ff8eee724792da904c1
s=src/node115-transient-rollback-branches/physical
earlier=research/work-items/RE-011-node115-transient-rollback-branches/inner-remove-i3918
git archive "$base" "$s" "$earlier" | tar -x -C "$tmp"
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$tmp/$s/Cargo.toml" \
    --target-dir "$tmp/release-probe" -- --emit=obj
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
h=thinlto_w3_matrix
CARGO_TARGET_DIR="$tmp/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/harness/$h/Cargo.toml"
python3 -B "$d/rebuild.py" "$tmp/release-probe" "$tmp" --source "$tmp"
```
