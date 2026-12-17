# RE-002 · Residual quicksort and drift callers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The two quicksort harnesses from the [residual census](../RE-002-node115-sysroot-residual-census/)
had 181 partially placed rust-core callers. The [replay](rebuild.py)
checks each original compiler member, unlinked bytes, FDE digest and
RELA table. It regenerates all 63 previous [import placements](../RE-002-node115-sysroot-imports-link/)
and 118 [peer substitutions](../RE-002-node115-sysroot-peer-relocations/),
including the rejected peer bytes and mismatch positions.

| Harness | Callers | Bytes |
| --- | ---: | ---: |
| rsc_c_qp1 | 121 | 201,693 |
| rsc_c_qp2 | 60 | 99,251 |

Twelve completed or reassigned entries are excluded.
Helper proposals come from compiler-compatible sections and GOT
pointers. The literal and source location searches use complete
compiler constants, library paths, lines and columns. The verifier
freezes the domains for both builds before comparing placements.
Every one of the 304 internal edges names the compiler symbol of
its destination. No extra credit is assigned to outside helpers.

## Results

The [report](linked-comparison.json) records 15,252 unmasked
whole-body scores and the distances for each first assignment.
Nine callers have only fixed references. The first assignment
matches another nine. The remaining 163 require target selection.
The [additive comparison](../RE-002-node115-hashbrown-collections-iterator-link/)
accounts for 10,836,624,244 complete combinations, enforcing a
single binding at repeated references to each symbol.
The final joint winners must pass SHA-256 and exact bytes.

| Stage | Equal bytes out of 300,944 |
| --- | ---: |
| Fresh compiler sections | 291,475 |
| Previous registration | 298,223 |
| Common references only | 297,136 |
| Complete callers | 300,944 |

All 2,447 fields are placed. All 3,463 wrong destinations and
300,944 one-bit mutations fail. The results cover the caller
sections only. Layout identities and whole-library equality
remain unverified.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-sort-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/rq.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc_c_qp1 rsc_c_qp2; do
  CARGO_TARGET_DIR="$tmp/sites" cargo +1.95.0 build -j 2 --release --offline --locked \
      --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
