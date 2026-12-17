# RE-009 #3910 storage checkpoint collector ownership

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 830f7c7aceef8021af6989ac0bb3ebf67d95be99 with this packet and
src/node115-db/tests/checkpoint_allocation.rs. Static ELF VAs only.

## Reproduce

From root with cached packages and Python 3.12, use a fresh work directory.

```sh
q=research/work-items/RE-009-node115-retention-row-count/collector-ownership
w=$(mktemp -d work/collector.XXXXXXXX)
bash "$q/build.sh" "$w" > "$w/result"
cmp "$q/offline.log" "$w/result"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: The prior [478-byte negative and full native disassembly](../skip-fold/offline.log)
remain intact. With four codegen units and import limit 70, two independent
rustc 1.95.0 object builds of the same retention probe produce both cleanup
paths. At +0x1b6 the source iterator alone is released before unwinding.
At +0x1c9 the destination guard runs first. Both resume through the checked
_Unwind_Resume PLT entry. The actual local drop and fold bodies reproduce
the prior helper hashes and allocator references. The probe tail's +91
relocation and the native call at 0x38c529f identify the collector.

Test results: Propose rust-alloc 0x3d5dab0..0x3d5dc96, 446/486 raw,
442/442 outside eleven four-byte PLT32 or GOTPCREL operands. body.json
lists the linked destinations and decoded offset in compiler.hex.
All 486 one-byte corruptions rejected including changes in those fields.

Runtime logs: offline.log includes six tests per debug and release profile.
At +0x23 through +0x51 the source capacity times 32 is divided by 24.
At +0xf5 through +0x12f nonzero capacity with leftover bytes enters
reallocation with null result leading to allocation failure. At +0x13d
the returned capacity is independent of remaining row count. Tests check
eight capacities, spare slots, all-kept rows, zero-capacity paths, unchanged
base for exact multiples and distinct surviving inner buffers for aliases.

These are pinned compiler observations. The offline tests use the default
allocator. No allocation failure injection, external allocator body match,
original build option recovery, caller identity or full gate is claimed.
Next examine the large sort called through 0x64e9268 for stable tie handling.
