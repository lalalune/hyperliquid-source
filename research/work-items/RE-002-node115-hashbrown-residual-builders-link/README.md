# RE-002 · B-tree builders and two jump tables

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two B-tree bulk_push specializations in rsc5_kvleaf_a each use
one external five-entry dispatch table from three instruction
fields at offsets 281, 956 and 1,003. Treating this reference as
a literal fails because the read-only source section has five
PC32 relocations back into the caller.

The [verifier](rebuild.py) checks the original twenty zero bytes
and all five relocations to the caller section. Their addends
minus field offsets yield local labels 307, 302, 307, 312 and
399. Every label is a compiler instruction boundary. A candidate
table must start on a four-byte boundary in .rodata, and each
signed word plus the table base must equal its predicted label.
There is one complete table per caller. Moving either table by
four bytes fails. No caller displacement enters this search.

| Caller | Table base | Predicted destination sequence |
| --- | --- | --- |
| 0x1d0ad90 | 0x5cd390 | 0x1d0aec3, 0x1d0aebe, 0x1d0aec3, 0x1d0aec8, 0x1d0af1f |
| 0x4ccb100 | 0x912fb0 | 0x4ccb233, 0x4ccb22e, 0x4ccb233, 0x4ccb238, 0x4ccb28f |

## Cohort and controls

The replay checks all 48 outstanding methods in rsc_a_bp and 45
in rsc5_kvleaf_a against the original [residual census](../RE-002-node115-sysroot-residual-census/).
There are 82 rust-alloc and 11 rust-core callers. It excludes
31 completed or reassigned entries and rechecks 63 previous
[import placements](../RE-002-node115-sysroot-imports-link/) and 30
[peer proposals](../RE-002-node115-sysroot-peer-relocations/) including
all rejected bytes and mismatch positions. Each of the 46 internal
calls agrees with the compiler symbol of its destination.

The [comparison](linked-comparison.json) retains each trial list,
score digest and baseline. Five callers have only fixed references
and four match the first assignment. The other 84 require target
selection. The [whole-body checks](../RE-002-node115-hashbrown-collections-iterator-link/)
score 4,692 trials representing 173,136,747 joint assignments.
The final winners must match SHA-256 and every byte without masks.

| Stage | Equal bytes out of 148,726 |
| --- | ---: |
| Fresh compiler sections | 141,839 |
| Previous registration | 146,943 |
| Common fields only | 146,930 |
| Complete callers | 148,726 |

All 1,747 placements pass and all 2,213 wrong destinations and
148,726 one-bit mutations fail. The tables are external witnesses
only. No separate data credit or whole-library identity is claimed.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-builders-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/rl.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc_a_bp rsc5_kvleaf_a; do
  CARGO_TARGET_DIR="$tmp/sites" cargo +1.95.0 build -j 2 --release --offline --locked \
      --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
