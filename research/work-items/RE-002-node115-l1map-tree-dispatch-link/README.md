# RE-002 · Earlier tree dispatch roles

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At `80dccff13` these 17 Wave 12 Rust alloc entries in
[L1Map pairs](../RE-001-node115-l1map-pairs/README.md) still retained
masked relocations. Rebuild them using Rust 1.95.0 ThinLTO objects,
preserving the original [source](source-code.bin) hashes. Raw equality
increases from 4,416 to 4,823 of 4,823 [linked bytes](linked-code.bin).

## Disjoint placements

[Replay](rebuild.py) excludes all 17 measured trees and all 48 #8298
additions from the caller census. Decode each direct branch in its
complete FDE. Verify both dispatcher branches and the earlier dispatch
hashes. Screen candidate recursive definitions up to 16 MiB before
each entry, excluding only their compiler relocation fields. Verify
every selected recursive body in full using the disjoint import,
sysroot and node.rs Location witnesses. The 36 surviving paired tree
entries agree on shared imports and local data. No helper receives
coverage here.

* Six 263-byte entries have a 206-byte dispatcher. In the first and
  third regions, distinguish entries with a second 279- or 289-byte
  caller from entries with only the dispatcher. Associate the first
  group with the recursive copy reached through a 1,085-byte caller
  of another 263-byte entry, and the second with the corresponding
  1,110-byte caller. In the middle region the two dispatches share the
  only recursive copy with three such 1,085-byte users.
* Eleven 295-byte entries have a 255-byte dispatcher and a 254-byte
  paired queue. Check the complete sibling queue and read its growth
  GOT entry. In the first region the entry with three direct callers
  uses the only recursive copy with no other direct users. The other
  two use the copy shared through a 1,252-byte caller. A separate
  545-byte dispatcher pairs another queue and a 295-byte entry.
* In the middle region two reused growth roles share the recursive
  body also reached by the disjoint 10,761-byte caller. The three new
  growth roles share the only recursive copy without outside users.
  In the third region two free copies remain. Predict their order by
  the corresponding growth roles in the first region. The ordering
  inference applies to `0x51eddf0`, `0x51ef3c0` and `0x51f0760`.
  These local caller and order hypotheses do not establish every
  indirect edge or original type. Preserve all candidate sets in
  [the report](linked-comparison.json).

## Verification

Construct every predicted section before reading any measured body.
Apply 51 GOTPCREL, 34 PC32 and 17 PLT32 fields. Check all 17 complete
FDEs and their unwind profiles. All 102 individual field perturbations
by eight fail in 102 bytes combined. All 40 alternative helper controls
fail in 108 bytes combined. Each one-byte shift fails. The 11 distinct
recursive helpers have 708 checked fields counting repetitions.

```sh
p=research/work-items/RE-002-node115-l1map-tree-dispatch-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved object sets reproduced the three outputs with `--objects`.
Separate verification rebuilt every field and checked registry IDs,
source and target hashes and witness disjointness. The two focused
collection tests passed. Three other paired entries at `0x370dea0`,
`0x370e6a0` and `0x3711810` lack a match for the recursive definition
named by the parent build. No whole-library claim is made. No captured
binary was run.
