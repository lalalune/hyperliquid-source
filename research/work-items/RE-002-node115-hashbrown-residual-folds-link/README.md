# RE-002 · Map destruction, slice sorting and iterator folds

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) covers 32 methods in rsc4_mapdrop_a,
31 in rsc_c_sort1 and 31 in rsc4_enumfold_k. There are 62
rust-core and 32 rust-alloc methods. Seven other records were
already complete or reassigned. The pinned registry had 16
original [compiler sections](../RE-002-node115-sysroot-residual-census/),
47 prior [import placements](../RE-002-node115-sysroot-imports-link/)
and 31 [partial peer results](../RE-002-node115-sysroot-peer-relocations/).
The verifier reproduces those placements and the rejected trial
bytes and mismatch positions for every peer result.

## Comparison

The [same whole-body checks](../RE-002-node115-hashbrown-residual-sort-link/)
link 301 imports, 141 GOT references, 160 direct callees, 86
source locations and 13 literals. Every one of the 110 calls within
this group names the compiler symbol at the destination.

Nine methods have only fixed references. The first assignment
matches four others and 81 require target selection. The
[report](linked-comparison.json) retains every ordered list, score
digest and losing count. The verifier scores 2,329 complete callers
to account for 3,881,563 joint combinations. It checks every final
winner against SHA-256 and the complete FDE bytes.

| Stage | Equal bytes out of 94,801 |
| --- | ---: |
| Fresh compiler sections | 92,077 |
| Previous registration | 93,643 |
| Common references only | 93,825 |
| Complete callers | 94,801 |

All 701 placements pass. The verifier rejects 953 alternate
destinations and 94,801 one-bit changes. This covers the measured
code only. Full object and private type identity remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-folds-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/re.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc4_mapdrop_a rsc_c_sort1 rsc4_enumfold_k; do
  CARGO_TARGET_DIR="$tmp/sites" cargo +1.95.0 build -j 2 --release --offline --locked \
      --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
