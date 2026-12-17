# RE-002 · B-tree insertion and removal callers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [verifier](rebuild.py) regenerates all independent and finite
reports from five existing studies. It checks every byte of those
outputs, including all earlier rejected placements. Of the 145 Wave 12
finite callers, 45 were already complete or reassigned. The remaining
100 rust-alloc callers are grouped below.

| Study | Nearest helpers | Target-selected |
| --- | ---: | ---: |
| [Entry](../RE-002-node115-btree-entry-link/) | 9 | 20 |
| [Insertion layout](../RE-002-node115-btree-insert-layout-link/) | 5 | 26 |
| [Removal tracking](../RE-002-node115-btree-remove-link/) | 9 | 21 |
| [Map removal](../RE-002-node115-btree-map-remove-link/) | 2 | 6 |
| [Leaf removal](../RE-002-node115-btree-leaf-link/) | 0 | 2 |

## Prior results and controls

The previous registry had 50 unlinked sections, 48 partial
[peer placements](../RE-002-node115-collections-peer-relocations/)
and two [stride placements](../RE-002-node115-btree-strides/).
The verifier checks both previous stride substitutions at
0x35b4b90 and 0x4d1ba20 against their archived compiler bytes.
It recomputes all 16 stride trials including the 14 losing digests
and mismatch lists. Both historical winners agree with the separate
leaf evidence. Neither is an additional caller.

The [report](linked-comparison.json) retains the six failed entry
predictions, deferred groups and nearest prediction failures from
the earlier studies. The replay checks all fixed runtime, payload
and helper references. It reorders the original candidate pools
by distance then address. Each assignment must match the previous
winner and the entire target caller. The five previous studies
enumerate the products directly. A second [whole-body check](../RE-002-node115-hashbrown-collections-iterator-link/)
uses 404 scores for the 408 combinations. Multiple fields naming
the same helper stay tied.

| Stage | Equal bytes out of 45,024 |
| --- | ---: |
| Fresh compiler sections | 42,960 |
| Prior registration | 44,046 |
| Common references only | 44,474 |
| All caller fields | 45,024 |

All 517 placements are checked. The verifier rejects 913 wrong
destinations and 45,024 one-bit changes. The results establish
complete caller bytes only. The helper implementations, original
generic identities and full link remain separate questions.

For the earlier studies, retain the original ThinLTO and vendor
objects in `work/target/thinlto-surge` and `work/target/pr-merger-1-*`
as described in [the entry replay](../RE-002-node115-btree-entry-link/).
Use `--objects` to specify a different root. The second replay also
used `--overlay work/target/w20-unattributed-a-verify` to prefer
any matching units in that separate build. Both collection builds
were clean and the five outputs agreed byte for byte.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-edit-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/ce.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps"
```
