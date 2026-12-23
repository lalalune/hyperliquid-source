# RE-010 #3925 · Reclaiming reverse subaccount buckets in place

Vaults, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c447e1302a14061676263d0d7063fa61697329a6. MIT. Static only.

## Reproduce

Repository root, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0.
Standalone Rust std, no Cargo dependencies.

```sh
set -eo pipefail
d=research/work-items/RE-001-i3925-subaccount-create-ownership/reverse-reclaim
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

Previously reverse-growth followed replacement allocations. Here we enter
the same reserve FDE [0x3ee2c20,0x3ee33c1) directly with the arguments
from 0x3eceb96 (slot 0x64e62c0). See ../reverse-growth/raw.txt, checked
again by run.sh. All addresses are ELF VAs. At 0x3ee2c73 the inclusive
half-capacity test includes the pending insert. The two signed compare
loops and OR with 16 bytes at 0x454f80 turn live tags into 128 and both
kinds of spare lane into 255. The packet supplies just the three missing
pcmpgtb forms to x86_115, checking encodings and zero left operand,
and models the 16-byte memmove through 0x64df568.

The 0x3ee2e49 comparison uses signed overflow to select 128. Each
index points to a stored hash at row stride 48. If the source and
available lane share a home-relative group of 16, only the tag and
mirror need restoring (0x3ee2e21). Otherwise 0x3ee2f65 selects a move
to empty (leaves stale index bytes) or a swap with another pending
entry. After a swap the displaced index gets a new bounds check at
0x3ee2f86 and is processed at the same source. Growth allowance resets
at 0x3ee300a. These are inferred map semantics over synthetic states.

## Results and limits

14/14 normal returns match the independent reclaim.rs output across
every index, tag and mirror byte, no masks. Descriptor, return sentinel
and rows checked separately. Each log line gives size, live positions
(in row order), allocation digest and branch trace. All rows collide
at stored hash (53 << 57) + 30. Three adjacent larger counts reach
allocation entry 0x3ee3020, two invalid indices reach 0x3ee32d0 before
descriptor change. Three mutations fail. Initially the keep-tag shift
mutation survived the swap/move fixture [14,30] which never visits
that shift. The dedicated [30] fixture detects it. Two builds agree.

No new byte registration (existing node115-w20-vendored-deps-3ee2c20),
gate, allocator, unwind or whole-ELF identity claim. Small tables and
reachability via actual deletions are untested. Next check the creation
caller and owner lookup when the insert replaces a displaced child.
