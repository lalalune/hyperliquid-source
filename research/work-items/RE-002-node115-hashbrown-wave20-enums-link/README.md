# RE-002 · Wave 20 B map and deque destructors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) checks the remaining 171 map and deque
variant destructors, two BTreeMap drop bodies and one iterator drop
guard in the [Wave 20 B census](../RE-001-node115-wave20-unattributed-b-census/).
All 174 unlinked release sections and their relocation geometry
match the originals. The 152 intermediate [peer placements](../RE-002-node115-collections-peer-relocations/)
are replayed with their rejected bytes and original mismatch
locations. The other 22 retain the census source.

## Candidate evidence

Compiler-compatible sections come first. Additional direct targets
are ordered by distance to the caller and then by address. Every
registered dying_next, BTree or VecDeque drop member must pass a
full target hash and FDE extent check. Additional BTree and VecDeque
drop candidates are unmeasured 40 to 1,024 byte FDEs within 16
entries of a registered family member, with a matching six-byte
entry prefix. The [report](linked-comparison.json) keeps their
hashes, extents and the score and address-list digests. No
measured operand determines a trial destination.

The independent pool generation is followed by whole-function
selection. One first assignment matches. The other 173 require
target selection. Of 310 direct calls, 171 reach registered
dying_next targets, 23 use extra registered drop choices and 104
use neighboring FDEs. The other 12 agree with compiler candidates.
The replay checks 163,264 axis scores, then requires complete
SHA-256 and unmasked byte equality. The caller bytes do not prove
the callee implementations, original type arguments or entire
library.

## Reconciliation and controls

Full regeneration covers the [enum](../RE-002-node115-wave20-enum-link/),
[enum pair](../RE-002-node115-wave20-enum-pair-link/) and
[iterator owner](../RE-002-node115-wave20-iterator-owner-link/)
studies. Their 91, 69 and 11 applicable finite matches are
disjoint and give the same caller bodies. Eight earlier failed
predictions remain visible.

Separate archive checks tie 105 earlier sysroot deque trials to
the [generic methods](../RE-002-node115-hashbrown-wave20-generics-link/)
and 33 clone or growth plus 199 shrink trials to the [VecDeque
methods](../RE-002-node115-hashbrown-wave20-deque-link/).
These checks authenticate earlier scripts and outputs and compare
each previous source hash, negative control, raw count and linked
body with the corresponding newer trial and native FDE. They do
not add any of those 337 methods to this packet's totals.

| Stage | Equal bytes out of 45,241 |
| --- | ---: |
| Original unlinked sections | 42,279 |
| Prior registry | 44,007 |
| Common references only | 44,164 |
| All fields placed | 45,241 |

The verifier checks 810 references and rejects 1,120 incorrect
destinations and 45,241 single-bit changes.

## Offline replay

The [log](offline.log) records two runs against separate output
directories. Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump,
Python 3.14, pyelftools 0.33 and Capstone 5.0.7. A temporary
directory exposes a single jemalloc build to the previous
scripts if multiple allocator builds share a release directory.
The original compiler outputs remain untouched.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-enums-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-enums.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-b-census
CARGO_TARGET_DIR="$tmp" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/Cargo.toml" --profile release \
    --target x86_64-unknown-linux-gnu --offline --locked
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
