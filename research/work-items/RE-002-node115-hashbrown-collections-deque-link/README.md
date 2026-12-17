# RE-002 · Remaining Wave 12 deque bindings

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [collections census](../RE-002-node115-collections-monomorph-census/)
contains 208 VecDeque growth and push records. The [replay](rebuild.py)
selects the 157 growth and two push callers still partial at the
pinned registry. The original rust-alloc IDs remain unchanged.

These 159 intervals were already measured in the separate
[finite growth report](../RE-002-node115-vecdeque-growth-link/).
This packet reconciles that result with the current registrations.
It claims no new discovered intervals or new independent predictions.
The replay recompiles the allocator wrapper and regenerates both the
independent and finite growth outputs, including the seven failed
RawVec predictions. It uses the extended CopyU32 probe from that
packet. Wider compiler coverage supplies eligible helper entries
for all seven sites that failed with the original harness alone.

The [comparison](linked-comparison.json) verifies every compiler
section against the census bytes and relocation layout. It rebuilds
132 [peer substitutions](../RE-002-node115-collections-peer-relocations/),
including rejected trials and exact difference offsets. The other
27 start from original unlinked bodies. The registered candidates
had 23,670 equal bytes. Fresh compiler bodies have 22,710 and
binding the 314 fixed imports gives 23,850.

For each caller the replay orders the eligible GOT entries by
distance from helper to caller, breaking ties by slot address.
That fixed prediction succeeds nine times and fails 150 times.
All 6,840 complete slot assignments are retained with their SHA-256
digests and per-slot compiler aliases. The per-caller trial matching
the target digest is unique. The replay rejects 6,689 alternative
displacements and 24,435 bit flips. Final equality covers all
24,435 bytes and 473 fields without masks.

A growth trial uses complete RawVec helper matches. Push trials
also depend on earlier whole-growth matches. The comparison
does not identify the original link map, concrete application types,
separate helper bodies or the full library.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-deque-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/collections-deque.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
export CARGO_BUILD_JOBS=3
python3 -B - "$tmp" <<'PY'
from pathlib import Path
import runpy
import sys
p = "research/work-items/RE-002-node115-vecdeque-growth-link/rebuild.py"
runpy.run_path(p)["rebuild"](Path(sys.argv[1]))
PY
deps="$tmp/build/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps"
```
