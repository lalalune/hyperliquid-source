# RE-002 · Remaining Wave 12 tree destructor calls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) reconciles the earlier
[finite destructor search](../RE-002-node115-btree-drop-placement/)
with the remaining 270 partial Wave 12 rust-alloc candidates.
The 22 completed or reassigned intervals are excluded. All 292
original comparisons regenerate, including their locality misses.
This rechecks existing finite matches and creates no new intervals.

The verifier binds the original symbols and relocation layouts
from the [collection census](../RE-002-node115-collections-monomorph-census/).
It reconstructs 45 [peer placements](../RE-002-node115-collections-peer-relocations/),
their rejected alternatives and their prior source pointers.
The other 225 retain the original compiler bytes. The registry
had 36,994 equal bytes. Compiler sections have 36,815 and
the direct allocator references bring that to 37,038.

The first prediction for each caller uses the nearest helper of
its class with lower addresses breaking ties. This succeeds at
five sites and fails at 265. The finite search enumerates all
249 iterator helpers or 233 nested destructor candidates as
appropriate. A nested candidate has two direct calls to a shared
verified iterator. These families include provisional and finite
helper placements. They do not prove concrete Rust element types.

The [comparison](linked-comparison.json) stores both ordered
candidate sets by address, SHA-256 over each ordered series of
trial digests, every nearest prediction and its initially tested
digest, and the previous comparisons. The trial order within a
class is ascending numeric address. All 66,398 complete trials
yield one matching digest per interval. All 382 fields and
38,141 bytes are placed without masking. The verifier rejects
641 alternate destinations and 38,141 bit changes. This result
uses target selection and provides no additional helper or
whole-library credit.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-drop-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/cb.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps"
```
