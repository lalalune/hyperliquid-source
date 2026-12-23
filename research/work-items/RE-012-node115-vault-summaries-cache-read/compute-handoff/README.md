# RE-012 #3921 | Compute poll to cache update

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1beb02f8b14a5714650675fa09d40b9395c17e6a. Only this directory changes.
The live-count replay stopped at the mismatch branch. This comparison
follows the ready path from that branch to update payload entry.

## Reproduce

From repository root, Python 3.12.3 and rustc 1.95.0, Linux x86-64.
Uses ../count-return/build.sh and the info-api lockfile offline.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/compute-handoff
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence and comparison

offline.log records ELF VA FDE extents and hashes, relative addends,
then for cached 6 and live 5 each VA, raw bytes, operation and successor
from 0x29694bd. Calls at 0x2969544 and 0x297f5e0 resolve through
0x6443108 and 0x6442ad8. The inner poll's 0x29b1d20 wrapper calls
0x2a58040 with state and compute label. Supply its three result words
and resume at 0x29b1d9e. The length travels via stack offsets 24,
48 and 72. Both ready drops and reverse frees precede 0x2969610.
The tail jump at 0x29d5b6c leaves RDI pointing to capacity, pointer,
length, cache and update descriptor pointer, with return to 0x2969615.
These are observed word transfers. Vector names follow the writers packet.

- Change types: non-ui
- Test results: 75/75 per release build (60 update, 15 skip).
- Runtime logs: offline.log rows contain cached, live, Rust refresh calls,
  supplied triple and observed destination.
- Proof of change: all five mutations fail, covering three length loads,
  ready tag and cache capture. Released boxes are poisoned.

Rust compares refresh decisions only. Supply R12 after initialization,
model allocation and clocks, disable tracking and use an uncontended
cache. Large synthetic words test transport only. No node execution,
masking, complete function comparison, pending/unwind coverage, registration
or gate. Next replace the synthetic result with the empty-table compute
path and follow the writer through release.
