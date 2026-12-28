# RE-012 #3921 · Matching the tree reached from 0x2a37270

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. The two input packets are
unchanged through 8bf9867cbffe32a5f335b85e251438a00fc1a71a.

The reader's cleanup call at 0x2a37d0e reaches 0x29eb680. Its tail jump
reaches 0x246f720. The [interest probe](../RE-015-i3921-interest-map-unwind/probe.rs)
previously matched only the wrapper. Changing just the ThinLTO codegen unit
count from one to two makes the same probe emit **both** functions together
with zero differences outside relocation fields. The wrapper's PLT32 symbol
selects the tree object. No search by byte similarity or substitution of
the previously registered tree is involved.

| Build | Wrapper fixed equal | Tree fixed equal | Tree difference offsets (decimal) |
|---|---:|---:|---|
| Original, one unit | 54/54 | 807/825 | 18 bytes in groups beginning at 67, 270, 500 |
| Same source, two units | 54/54 | 825/825 | none |
| Two units, r2a row layout | 54/54 | 819/825 | 307–308, 673–674, 731–732 |

The [reader model](../RE-015-i3921-profiled-reads-r2a-115/harness/src/model.rs)
uses a 20-byte address and two u64s. Substituting those types for the probe's
one u32 and four u64s preserves the 40-byte row stride but changes three
pointer displacements from 0x160 to 0xb0. This rules out that substitution
for this tree build. Neither the original application types nor the node's
codegen unit count follows uniquely. The reader's own 15-byte store-order
gap at +0x174 remains open.

The replay compares complete FDE extents, CFI programs, augmentation strings
and the tree's 16 LSDA bytes. Only four bytes per ELF relocation are excluded
from fixed counts. All eight fields are checked separately, including both GOT
targets and the alloc panic location at navigate.rs line 600 column 48.
Unplaced raw equality is 54/62 and 825/849. No linking or execution.
The registry already covers these extents as node115-interest-map-unwind-29eb680
and node115-rsc-246f720. No new coverage, allocator or panic body proof,
whole-node equivalence or gate changes. Info API identity remains open.

## Evidence

Change types: non-ui

Test results: From this directory with Python 3.11+ and rustc 1.95.0 on PATH
with the Linux target installed, run the following. B points to the source
root containing artifacts/node/115/hl-node. The script reuses the MIT probe,
r2a verify.py and tools/byte_progress.py. It builds objects in fresh temporary
directories. The logs include full comparison output and compiler arguments.

```sh
set -eo pipefail
B="$(cd ../../.. && pwd)"
shasum -a 256 -c MANIFEST.sha256
python3 -IB replay.py "$B" --baseline | diff -u baseline.log -
python3 -IB replay.py "$B" | diff -u offline.log -
```

Proof of change: [Baseline](baseline.log) and [two-unit replay](offline.log)
record the 18-byte gain, the six-byte layout control and detection of a
one-byte mutation at +307. Static evidence only.
