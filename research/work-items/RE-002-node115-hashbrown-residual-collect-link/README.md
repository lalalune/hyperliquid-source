# RE-002 · Residual B-tree collection harness

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) rebuilds rsc4_btbulk_a from the
[residual census](../RE-002-node115-sysroot-residual-census/).
The 88 outstanding methods include 39 Reverse clones, 23 bulk_push
bodies, 14 BTreeMap::from_iter specializations, seven VecDeque
methods, four small-sort callers and one destructor. The remaining
27 harness rows were already complete or assigned elsewhere.
There are 44 rust-alloc and 44 rust-core callers here.

The verifier checks the original compiler member, full FDE,
unlinked bytes, symbol and relocation table at every start. It
rebuilds the [32 import placements](../RE-002-node115-sysroot-imports-link/)
and [54 peer substitutions](../RE-002-node115-sysroot-peer-relocations/),
including the rejected peer bytes and mismatch offsets. Two other
records still pointed to the original unlinked census. All 19
internal references name the compiler symbol at the linked callee.

## Candidate sets and checks

Runtime anchors and imports use the existing sysroot checks.
Compiler helper candidates use entire sections with only their
own relocation fields set aside during discovery. The replay
enumerates exact static literals and relocated source locations
by library path, line and column. It freezes each list before
scoring. Final comparisons are unmasked.

The four small-sort bodies at 0x53f23c0, 0x53fb3a0, 0x540f270
and 0x541a7a0 have only fixed fields. The other 84 callers
are target-selected. The [same additive comparison](../RE-002-node115-hashbrown-collections-iterator-link/)
checks 3,784 whole-caller scores and verifies the combined
winners byte for byte. The [report](linked-comparison.json)
retains the ordered lists, baseline distances, score hashes and
losing counts. It distinguishes the 44,832,817 joint combinations
accounted for mathematically from actual scores.

| Stage | Equal bytes out of 71,979 |
| --- | ---: |
| Fresh compiler code | 68,119 |
| Registered partials | 70,850 |
| Common references alone | 70,763 |
| Complete callers | 71,979 |

All 993 fields are placed. All 1,314 alternative destinations and
71,979 one-bit changes fail. No concrete private type name, external
helper implementation or whole-library equality follows from the
selected placements.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-collect-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/rb.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc4_btbulk_a; do
  CARGO_TARGET_DIR="$tmp/sites" cargo +1.95.0 build -j 2 --release --offline --locked \
      --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
