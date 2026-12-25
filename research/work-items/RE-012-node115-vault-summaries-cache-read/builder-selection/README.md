# RE-012 #3921 | Does a built parent vault survive the cutoff and vector growth?

Info API, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 7ab9ac9a9c7bf8103331814e9b1a1d0f50ae06ed.
Only this directory changes. Static observation with a synthetic cache
handoff. Previously the builder and reader used separate fixtures, and
the builder returned a marker for a nonempty set.

## Reproduce

From the root on Linux x86-64, Python 3.12.3, GNU objdump 2.42 and
rustc 1.95.0 (59807616e), use both locked offline Cargo release builds
from [parent-tree-read](../parent-tree-read/README.md) with the same
src/node115-info-vault-summaries-select lockfile and run

```bash
set -e
d=research/work-items/RE-012-node115-vault-summaries-cache-read/builder-selection
bash "$d/run.sh"
objdump -d -Mintel --start-address=0x2f0be20 --stop-address=0x2f0c1e8 artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//' | cmp - "$d/builder-clone.txt"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence and comparison

ELF VAs. See ../disassembly.llvm.txt for the builder, cutoff and iterator,
builder-clone.txt and ../parent-tree-read/clone.txt for both recursive
functions. offline.log records seven exact FDE sizes and hashes. The
interpreter follows the call at 0x2ed7951 to 0x2f0be20 and its recursive
calls at 0x2f0be57 and 0x2f0bf27. Six builder calls write directly into
consecutive 120-byte cache slots. The harness supplies their addresses
to 0x235d840. No direct call between these bodies is inferred.

The cutoff fragment [0x296961e,0x29696d8) receives a synthetic clock.
The builder clamps pre-epoch time at 0x2ed7a43, converts signed equity
to double at 0x2ed7a47 and divides by the double at 0x4599a0. Equity
itself is stubbed at the resolved call from 0x2ed7922. The Rust probe
uses both signed limits, 2^53+1, small signed amounts and zero. Across
five successive millisecond clocks the unfiltered-by-leader result counts
are 6, 6, 3, 1, 0. Either leader keeps three rows even at cutoff 3.
Six rows take the 480 to 960 byte realloc path.

## Results and limitations

- Change types: non-ui
- Test results: 15/15 cases per build. The comparison includes names, TVL
  bits, creation milliseconds, closed flags, all ordered child bytes,
  count and capacity. Address fields and unchanged cache allocations
  are checked separately against the fixtures. The three independent
  mutations change leaf stride, cutoff subtraction and division.
- Proof of change: compare_batch.py now uses both real clone functions
  on the same records. No rewriting of the builder output or byte masks.
- Runtime logs: offline.log gives case, cutoff, count, capacity, abbreviated
  rows and SHA-256 of the full Rust line excluding newline. Only the
  independent Rust probe executes natively.

No new window or gate requested. Allocation, realloc and memcpy remain
simulated. No lock scheduling, cache publication or wire equivalence
claim. Next trace the handoff from the lock payload to the iterator.
