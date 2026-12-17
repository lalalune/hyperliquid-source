# RE-002 · Remaining Wave 20 sysroot monomorphizations

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This [replay](rebuild.py) covers the remaining 179 partially placed
methods in the [Wave 20 sysroot census](../RE-002-node115-wave20-sysroot-mono-census/).
All come from the 16-codegen-unit build. The pinned registry has
1,113 completed or reassigned entries. Two further insertions
at 0x1ca8e10 and 0x4c7e0d0 are covered by the earlier [collection
splits](../RE-002-node115-hashbrown-collection-splits-link/) and
are omitted here.

## What the compiler sections establish

The 139 rust-alloc callers and 40 rust-core callers retain their
original symbol, section hash and relocation geometry. Of the 108
references between measured methods, 27 agree by symbol and 81
use distinct compiler names. Every one of the 108 references must
match the recorded callee's full compiler section digest and size.
The [report](linked-comparison.json) records both names.

The initial domains come from compiler-compatible sections, complete
source locations, constants and runtime anchors. Alternative helpers
use registered families and their dynamic pointer slots, with every
candidate FDE extent and target digest checked. The verifier freezes
the candidate sets before comparing the linked caller. A member of a
related family is a trial address only. It does not prove that
callee's implementation or original generic arguments.

For 16 callers the initial compiler-compatible pool alone is
insufficient. The additional 38 fields include 24 quicksort slots,
eight destructor calls, four recursive insertions and two drift
calls. Their original choices and the selected registered IDs
remain in the report. No measured operand supplies an address.

## Results and controls

The verifier uses 74,974 [whole-body scores](../RE-002-node115-hashbrown-collections-iterator-link/)
to check the frozen assignments. Four callers have only fixed
references. Five more match the first assignment. The remaining
170 require target selection. Every combined winner must pass
SHA-256 and a complete unmasked comparison.

| Stage | Equal bytes out of 117,261 |
| --- | ---: |
| Original unlinked sections | 112,117 |
| Common references only | 114,568 |
| All fields placed | 117,261 |

All 1,393 placements pass. The replay rejects 2,143 wrong
destinations and 117,261 single-bit changes. This verifies
the measured caller bodies only. Whole-library equality remains open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. The [log](offline.log) records two replays
against existing separate compiler output roots. The following
commands reproduce the selected build in a fresh root. No captured
program or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-generics-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-generics.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-wave20-sysroot-mono-census
sh "$p/harness/build.sh" 16 "$tmp"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
