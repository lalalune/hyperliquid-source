# RE-002 · B-tree clone and small sort callers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [verifier](rebuild.py) reconciles the remaining finite trials of
the [B-tree clone](../RE-002-node115-btree-clone-link/) and
[small sort](../RE-002-node115-sort-reverse-link/) studies. It
regenerates the full independent and finite outputs of both studies
before selecting the 85 outstanding callers. Ten completed or
reassigned entries are excluded. The [report](linked-comparison.json)
retains the incomplete sibling payload for 0x246c9a0. A finite caller
match does not establish the missing node.rs:670:9 location for that
sibling.

| Caller | First choice | Target-selected | Total |
| --- | ---: | ---: | ---: |
| B-tree clone or clone_subtree | 6 | 59 | 65 |
| Small sort with scratch | 6 | 14 | 20 |

The 65 rust-alloc callers include 19 wrappers and 46 recursive
clones. Compiler sections and references are checked against the
Wave 12 census. External anchors, recursion and four sibling data
clusters determine the common fields. For the 20 rust-core methods
the previous search supplies whole compiler-compatible sort helpers.
The choice order is distance then address. All 1,982 complete
assignments enter the [same unmasked comparison](../RE-002-node115-hashbrown-collections-iterator-link/).
Each caller has one match in its finite set.

The previous registration used 30 untouched compiler sections
and 55 [partial peer placements](../RE-002-node115-collections-peer-relocations/).
The replay checks those 55 rejected proposals including bytes
and mismatch positions.

| Stage | Equal bytes out of 71,653 |
| --- | ---: |
| Fresh compiler sections | 65,820 |
| Previous registration | 68,785 |
| Common fields | 71,116 |
| All caller fields | 71,653 |

The replay places 1,478 references. It rejects 1,924 incorrect
destinations and 71,653 one-bit changes. The earlier rejected
sibling data, wrong recursion and helper controls are also
reproduced. Scope is limited to the measured callers. Whole
objects, generic identities and the full link remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-clone-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/cc.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps"
```
