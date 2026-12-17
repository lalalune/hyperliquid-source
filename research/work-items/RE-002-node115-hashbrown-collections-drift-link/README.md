# RE-002 · Driftsort wrappers from the collections census

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) checks 445 partial rust-core wrappers
against two complementary finite searches. The [original search](../RE-002-node115-driftsort-main-placement/)
accounts for 202. The [cleanup search](../RE-002-node115-driftsort-cleanup-link/)
accounts for 243. Both had recorded complete caller matches outside
the registry. This reconciliation adds no new helper identity.

The original 464 collections wrappers include 19 completed or
reassigned entries. One of those was registered after the pinned
snapshot. The verifier checks 0x476c990 against the separate
[TCP packet](../RE-002-node115-tcp-traffic-order-link/) and excludes it.
The cleanup replay holds out all 464 and the 137 Wave 20 callers when
enumerating helpers. It regenerates the collection subset only,
reconciling offsets into the original interleaved archive. It checks
all 244 cleanup collection trials, including one excluded from credit.

## Controls and result

The [field study](../RE-002-node115-driftsort-fields/) is regenerated
in full. The [report](linked-comparison.json) retains the earlier
partial states for all 445 measured callers and verifies the rejected
proposal bytes and mismatch positions for 358 of them.
Fresh unlinked sections have 108,865 equal bytes. Common references
account for 120,043. The earlier registry retains 120,090.

Across 22,556,481 complete assignments the nearest prediction works
for three callers. The other 442 require target selection. A match
establishes the encoded caller displacement. It does not establish a
unique source layout, the helper implementation or whole-object equality.

The verifier places all 3,518 references and checks all 122,427
bytes without masks. It rejects 4,672 wrong displacements and
122,427 one-bit changes.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-drift-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/cs.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
earlier=a1b5a7fa6fe3bae28f26d8de5babbd1464e5e7a9
git show "$earlier:research/byte-windows.json" >"$tmp/previous.json"
p=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps" "$tmp/previous.json"
```
