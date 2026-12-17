# RE-002 · Balanced-tree helpers and their callers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) covers one bulk_steal_right method, one
remove_leaf_kv, three bulk_push, eight bulk_build_from_sorted_iter,
five BTreeMap insertions and two iterator advances. It excludes the
two stride rows at 0x35b4b90 and 0x4d1ba20 covered by the separate
[insertion and removal replay](../RE-002-node115-hashbrown-collections-edit-link/).
Of the other Wave 12 methods in these families, 23 were complete
or reassigned in the pinned registry.

## Calls between measured methods

The three 228-byte bulk builders below have two compiler variants
with identical raw code and relocation geometry. The only differing
reference is at field 143. The original census representative
ends in 6b142451165446ccE. Its callee ends in 8f4b03a54e5dc256E.
The second compiler variant ends in d9a625dfd4e2e29bE and names
the callee ending in 87ae89f3dd94c649E, independently placed in
these three regions. The verifier retains both variants and the
original representative. The internal calls support the second
variant in these cases. They do not distinguish the actual source types.

| Caller | Field offsets | Verified helper |
| --- | --- | --- |
| 0x149d550 | 1,264 and 2,534 | 0x1499210 |
| 0x243c6d0 | 143 | 0x1d13340 |
| 0x39002f0 | 143 | 0x3584270 |
| 0x51d1500 | 143 | 0x4cfe1a0 |

All internal callees pass unmasked byte comparison before the dependent
callers are checked. The candidate sets consist of compiler sections
and registered functions in the corresponding families. Literal
references use complete compiler strings. Source locations use
relocated path, size, line and column. These are placement hypotheses
only for outside functions and data.

## Results

The [report](linked-comparison.json) preserves ten checked prior
[peer proposals](../RE-002-node115-collections-peer-relocations/) and
their rejected bytes and mismatch positions. Ten other entries were
unlinked compiler sections. Fresh code has 10,968 equal bytes.
The previous registration retained 11,136 and common bindings alone
yield 11,392. All 156 placements bring the complete callers to
11,588 matching bytes. Every result is target-selected.

The [joint comparison](../RE-002-node115-hashbrown-collections-iterator-link/)
scores 6,058 complete trials over disjoint symbol groups. Each
combined winner passes exact bytes and SHA-256. All 206 wrong
destinations and 11,588 bit mutations fail. This does not establish
the full link or complete library equality.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-balance-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/ck.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps"
```
