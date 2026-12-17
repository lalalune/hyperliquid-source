# RE-002 · Earlier queue insertions and dispatch users

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At `80dccff13` these 19 Wave 20 Rust alloc IDs retained masked source
relocations. Recover the six bindings per queue from disjoint functions
and compare the [linked sections](linked-code.bin) unmasked. Equality
rises from 4,511 bytes in [the original sections](source-code.bin) to
4,917 of 4,917 bytes. These IDs predate the 48 #8298 additions.

## Evidence

* Use [L1Map pairs](../RE-001-node115-l1map-pairs/README.md) to bind
  the Rust 1.95.0 ThinLTO sections by hash and compiler relocation
  table. Validate all 67 parent dispatches and their calls into the
  queues. The incoming call census excludes all 67 associated queue
  helpers and every #8298 addition. Require each prospective direct
  branch to belong to a complete instruction stream in another FDE.
* Read growth slots from unmeasured bounding callers at thirteen
  intervals. Require one eight-byte GOT step per intervening FDE.
  Predict six aliases via identical compiler dispatch shapes across
  regions. Where the shape repeats, identify the role by a 756-byte
  caller or a common user of the 292-byte dispatch. Verify the linked
  GOT referent against the named growth definition with just its own
  compiler relocation fields excluded. This check only screens the
  growth body. No new coverage is assigned to any growth helper.
* Reuse the [wrap census](../RE-002-node115-l1map-queue-cleanups-link/README.md).
  Compare the full wrap sections after placing their memory import.
  Seven insertions have one matching copy with no outside calls.
  Five identify a copy by a shared 689-byte operation and two by at
  least three large callers each. One has a common user of the
  dispatcher and copy. One has a copy with two 668-byte callers and
  another insertion. Three have two available copies. In that group
  use the first copy for the earlier pair of dispatches with both
  users in common and the second copy for the remaining dispatch.
  This is an ordering inference over these two distinct roles.
* Check separate 271-byte siblings at `0x24b9e30`, `0x454cf00` and
  `0x57eddb0` to position the local bounds message, Location and
  panic call. Verify message bytes, Location fields, RELATIVE paths
  and a common panic slot. Keep all [witnesses](linked-comparison.json).
  Growth, caller-role and alias hypotheses are local to these layouts.

## Verification

[Replay](rebuild.py) constructs all 19 predictions before comparison.
Apply 38 PC32, 38 PLT32 and 38 GOTPCREL relocations. Check every
complete FDE and its unwind profile. Every one-byte body shift fails.
All 114 individual eight-byte field perturbations fail in 118 bytes
combined. All 142 alternate wrap choices fail in 604 bytes combined.
The alternates are negative controls. None enter the predictions.

```sh
p=research/work-items/RE-002-node115-l1map-queue-users-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved object sets through `--objects` reproduced all three hashes.
Separate checks reproduced each field application and all registry
IDs, source hashes, target hashes and the direct witness exclusions.
The two focused collection tests passed. This does not establish all
source types, all possible indirect callers or whole-library parity.
No captured executable was run.
