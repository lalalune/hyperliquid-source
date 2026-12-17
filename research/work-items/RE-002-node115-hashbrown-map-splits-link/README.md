# RE-002 · Recursive BTreeMap splits from the L1 map

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [map helper probe](../RE-001-node115-foundation-map-helpers/)
reaches 74 insert_recursing bodies. The pinned registry already
has 63 fully linked bodies. This comparison excludes them and
links all eleven remaining intervals under their original rust-alloc
IDs. Five earlier [sysroot candidates](../RE-002-node115-sysroot-residual-census/)
match the same compiler bytes. The earlier partial placement
at 0x34ce260 improved 4,090 to 4,290 equal bytes. The replay
rechecks both those bytes and the rejected substitution.

| Stage | Equal bytes out of 44,053 |
| --- | ---: |
| Unlinked compiler | 41,829 |
| Previous registry | 42,029 |
| Directly placed references | 43,311 |
| Full placement | 44,053 |

The [replay](rebuild.py) validates the disjoint insert_entry
caller for each split and its order of direct calls. Its first
edge selects the split. When cleanup is needed, the next call
selects the value destructor shared with the split. The
remaining pair destructors are separate candidates within
128 KiB and six bytes of the value destructor's length. Each
must have the same sequence of inner callees. These search
bounds describe this cohort only. Some of the representative
compiler's destructors differ in length, and no callee body
credit is taken.

The [observer tree procedure](../RE-002-node115-hashbrown-observer-tree-link/)
also supplies candidate sets for source locations and literals.
The compiler's file suffix, line and column must match. Select
one anchor of each kind, then take the nearest compatible
copy for related constants. There are 1,760 full-body hypotheses
across all eleven splits, with one complete match per FDE.
Selection depends on target hashes. No measured displacement
supplies linker bytes.

The [report](linked-comparison.json) accounts for 583 four-byte
operands and rejects 1,479 alternate destinations and 44,053
one-bit mutations. Final equality is unmasked. These are layout
matches for compiler-generated BTreeMap methods. Application
types and whole-component identity remain open.

## Offline replay

Use Linux x86-64 Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The [offline log](offline.log) records the two
existing independent helper builds. To build fresh outputs,
repeat the block with two empty roots. No executable is run.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-map-splits-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/map-splits.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-foundation-map-helpers
CARGO_TARGET_DIR="$tmp/build" cargo +1.95.0 rustc -j 2 --bin map-probe \
  --manifest-path "$p/Cargo.toml" --release --offline --locked -- --emit=obj,link -C save-temps
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/release/deps"
```
