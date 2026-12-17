# RE-002 · Wave 20 B VecDeque methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) covers the 233 remaining rust-alloc VecDeque
FDEs in the [Wave 20 B census](../RE-001-node115-wave20-unattributed-b-census/).
It checks all 199 shrink_to, 20 clone, 12 growth and two drop methods
and omits 378 already covered windows. Each original release CGU body
and every relocation must agree with the prior section, offset and
symbol. The 204 earlier [peer placements](../RE-002-node115-collections-peer-relocations/)
retain both their accepted and rejected reference bytes and mismatch
positions. The other 29 callers retain their census sections.

## Candidate evidence

The [report](linked-comparison.json) records original compiler
candidates, fixed external references and additional helper trials.
The allocator slot for realloc comes from the authenticated
[BTree clone report](../RE-002-node115-btree-clone-link/), with the
target GOT slot and function entry rechecked. Calls use matching
compiler sections or verified registered RawVec growth, VecDeque
iterator and cleanup families. For fold, try_fold and cleanup the
candidate list also includes unmeasured FDEs within 16 entries of
those registered members. Each extra must have the same five-byte
entry prefix as a family member and length 64 to 1,024. Cleanup
candidates must also call or tail-transfer through the authenticated
sdallocx slot. The report retains each additional FDE's size, hash
and relevant deallocation sites. No destination is computed from
a measured operand.

Twenty callers needed additional choices beyond their matching
compiler sections. Of the 64 fields using such choices, 44 reach
registered family members and 20 use the neighboring FDEs. These
last 20 cover 12 fold, six try_fold and two cleanup references.
The original compiler domains and unsuccessful alternatives remain
reproducible. The method proves caller bytes with finite selection.
Generic parameters, helper implementations and full-library
identity remain open.

## Results and controls

The replay freezes all candidates, scores 169,284 [full-image
trials](../RE-002-node115-hashbrown-collections-iterator-link/)
with disjoint relocation fields, then requires SHA-256 and
byte-for-byte agreement for every unmasked caller. Two first
assignments succeed. The remaining 231 require target selection.

| Stage | Equal bytes out of 90,124 |
| --- | ---: |
| Original unlinked sections | 83,367 |
| Prior registry | 88,256 |
| Common references only | 88,807 |
| All fields placed | 90,124 |

The replay checks 1,890 references and rejects 2,223 incorrect
destinations and 90,124 single-bit changes.

## Offline replay

The [log](offline.log) records the two existing compiler roots.
Use Linux x86-64, Rust 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. To reproduce the build in a fresh directory,
use these commands without executing the node or its probes.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-deque-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-deque.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-b-census
CARGO_TARGET_DIR="$tmp" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/Cargo.toml" --profile release \
    --target x86_64-unknown-linux-gnu --offline --locked
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
