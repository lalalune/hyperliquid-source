# RE-002 · Recursive splits from three Rust sysroot harnesses

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [residual census](../RE-002-node115-sysroot-residual-census/)
and the pinned registry leave 42 open insert_recursing intervals
under these harnesses. Twelve previously completed or reassigned
intervals are excluded. All 42 retain their rust-alloc IDs and
layout-level attribution.

| Harness | FDEs | Final equal bytes |
| --- | ---: | ---: |
| rsc4_btnode_a | 29 | 100,540 |
| rsc3_nestedmaps_c | 8 | 34,244 |
| rsc2_a1_ins | 5 | 13,930 |
| Total | 42 | 148,714 |

The [replay](rebuild.py) verifies every unlinked compiler
section, symbol and relocation against the census. It rebuilds
the thirty [import placements](../RE-002-node115-sysroot-imports-link/)
and twelve [peer placements](../RE-002-node115-sysroot-peer-relocations/),
including all rejected peer bodies and difference offsets.
These previous partial placements had 146,683 equal bytes.

The fresh compiler bodies have 141,221 equal bytes. Imports,
unique GOT and call placements and unique literals give 146,462.
Each remaining direct call uses the nearest compatible FDE.
The [observer tree procedure](../RE-002-node115-hashbrown-observer-tree-link/)
tests ten message anchors against ten or twelve source
location anchors and places related constants by proximity.
There are 4,720 complete hypotheses. Exactly one per FDE
has the target digest. All 1,926 fields are placed.

The [comparison](linked-comparison.json) rejects 6,169 other
destinations and 148,714 single-bit changes. Final equality
uses no masks. The search depends on target hashes. It does
not establish private type names, separate helper bodies or
whole-library identity.

## Offline replay

Use Rust 1.95.0, Linux x86-64, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Repeat with two independent output roots.
The [offline log](offline.log) contains both comparisons. Each
harness has a distinct crate prefix and the verifier selects
only that prefix in the shared dependency directory. Neither
the probes nor the captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-splits-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/residual-splits.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc4_btnode_a rsc3_nestedmaps_c rsc2_a1_ins; do
  where=sites
  if [ "$name" = rsc4_btnode_a ]; then where=$name; fi
  CARGO_TARGET_DIR="$tmp/$where" cargo +1.95.0 build --release --offline --locked -j 2 \
    --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
