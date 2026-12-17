# RE-002 · Wave 15 IndexMap insertion wrappers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [RMP standard visitors harness](../RE-002-node115-rmp-serde-std-visitors-census/)
reproduces one compiler template for seven 382-byte IndexMap
wrappers. Fourteen aligned vector references take raw agreement
from 2,562 to 2,618 bytes. The remaining fourteen transfers
complete all 2,674 bytes. No masks remain.

## Disjoint reference search

Exclude the seven FDEs. Reuse the
[full insertion runs](../RE-002-node115-indexmap-wave21-core-link/)
and admit the additional core with the same direct reserve pair
inside the first run. This yields 33 possible insertion targets.
Remove all targets with direct outside callers. One disjoint
382-byte sibling at 0x2b6d730 calls a compatible hash helper at
0x2b41610 and jumps to one of the remaining cores. Its tail
destination is also removed.

Seven possibilities remain. Compile each complete wrapper with
the outside sibling's hash address and each possible tail call.
Exactly one candidate digest matches the registered target for
each FDE. All seven destinations are distinct. The
[report](linked-comparison.json) preserves every trial.

The bounded search uses whole target hashes. The public helper
body is 1,044 bytes, distinct from every selected specialization.
The evidence covers the wrappers alone. Application types and
the original graph remain open.

All 147 alternate destinations, 28 shifted fields and 2,674
single-bit changes fail.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-rmp-wave15-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w15-indexmap.XXXXXXXX")
git show d64240cf7f95109830ddee512d71fd7e3526bfe9:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-rmp-serde-std-visitors-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/Cargo.toml" -p hl_node115_rmp_stdv_bin \
    --target-dir "$tmp/w15" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

The [offline log](offline.log) records both replays.
