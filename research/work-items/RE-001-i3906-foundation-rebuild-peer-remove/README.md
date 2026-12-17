# RE-001 #3906: place the peer-map removal parent and its unwind records

Foundation, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b659f4b9e` (full revision and source hashes in provenance.json).
Static compiler comparison; no gate changes or new coverage claim.

## New result and overlap

The catalogue's `node115-foundation-l1map-scalar-removal-4ddda90` still
retains six PLT32 relocation fields. This packet places those actual compiler
fields and closes the **613-byte peer removal parent**, from 594 raw equal
bytes to 613/613 equal, without masks after placement. The Rust source is the
existing independently authored MIT node115-base implementation, instantiated
with u64 keys and i64 values by probe.rs. These are layout witnesses; original
nominal types remain unknown.

| Complete ELF VA interval | Before / extent | After | Credit |
|---|---:|---:|---|
| 0x4ddda90..0x4dddcf5 | 594 / 613 | 613 | New parent operand closure |
| 0x51d6f00..0x51d7034 | 280 / 308 | 308 | Existing tree body revalidated |
| 0x57f47c0..0x57f48e1 | 289 / 289 | 289 | Existing search revalidated |
| 0x580cf10..0x580d183 | 600 / 627 | 627 | Existing wrap copy revalidated |

The last three are supporting checks, not newly reconstructed bytes. All
1,837 bytes are compared after 22 genuine four-byte compiler relocations.
No instruction patching, assembly, clipping, padding or byte transplantation.
Placement uses recorded target addresses, not a prediction of original layout.

The parent fields at +36, +177, +327, +455, +557 and +609 bind to tree,
search, collection (0x5ba66c0), iterator (0x51db960), wrap and the dynamic
_Unwind_Resume PLT entry. Each internal referent is the exact symbol named by
this build's relocation. All five same-build child bodies match outside their
own compiler fields. Collection and iterator are **only relocation-qualified
support checks here**, not added to the placed-byte total. The deeper
remove_kv_tracking at 0x4d35630 is also checked as a complete same-build
relocation-qualified body; its recursive callees remain outside this result.

Tree data references check the 33-byte panic literal, two complete sysroot
Locations (path, length, line and column through their compiler relocations),
and allocator/panic GOT endpoints. Wrap's nine fields bind to the ELF
GLOB_DAT memmove import. Its register tail jump receives the imported pointer
through R13 then RAX; its indirect jumps are not treated as local CFG edges.
All four extents use exact FDE starts/ends, decode completely, and have local
direct branch destinations on instruction boundaries.

The fresh parent compiler **84-byte FDE, 32-byte CIE and 24-byte LSDA** agree
with target records after the existing encoding checker resolves CIE, function,
LSDA and personality references. The protected iterator interval is
[+448,+459), with landing pad +582. Existing peer caller checks are replayed
at 0x55a7095, 0x5394e78 and 0x539fc98; no exhaustive caller claim is made.
observations.json preserves original target/source bytes, hashes, operand
bindings, CFG edges, compiler exception bytes and exact comparison counts.

## Prior packet and drift

The coordinator snapshot lacks the prior peer-collect directory from commit
569dfe9c27865628ec46e579c46551fb4d333f73. All thirteen inputs recorded by that
commit's provenance were checked and are unchanged. Its original evidence
remains in that commit; no old packet is edited or copied into the active tree.
The new replay depends only on files present in this snapshot. The current
catalogue already places tree and wrap bodies in separate RE-002 packets.
The parent remains the unresolved comparison chosen here. Source ownership
is the foundation node115-base path in research/components.json; the seed catalogue contains zero items and explicitly directs analysis to
work-item records and the authenticated FDE index. The prior caller chain and
exact FDEs supply boundaries.

## Reproduce

From repository root, Linux x86-64 with Rust 1.95.0 / LLVM 22.1.2, Python 3,
Capstone and cached locked dependencies:

```sh
bash research/work-items/RE-001-i3906-foundation-rebuild-peer-remove/replay.sh
```

No arguments. The script checks MANIFEST.sha256, builds dependencies offline
with at most two jobs, compiles two fresh ten-CGU ThinLTO probes, compares
both against the recorded observations, then runs six existing offline Rust
boundary tests. Probe executables and captured artifacts are never executed.
Only reconstructed tests execute. Ten CGUs reproduce this context; they are
not asserted to be the original compiler partition. Exact flags are in replay.sh.

Controls reject changes at all 1,749 non-field bytes and all 88 operand bytes,
22 wrong destinations, eight shortened/extended bodies, four interior starts,
and corruption of each compiler FDE/CIE/LSDA record. Operand changes pass the
old mask and fail the placed comparison. Existing tests cover ring wrapping,
unsigned ordering, zero/absent values, 31/32/33 boundaries, promotion/demotion
and signed peer values. They do not execute or differentially test the target.

## Validation and limits

make doctor completed; make verify failed on the pre-existing packet digest
mismatch for `src/clearinghouse/src/margin_tiers.rs`. No bypass or unrelated fix.
make reproduce passed. Full suite/catalogue validation remains coordinator-owned.
Focused results are in validation.log. Initial development checks exposed
cross-object literal ownership and indirect tail jumps; the checker now resolves
those explicitly. One replay raced the observations update and failed its saved
JSON equality check; the finalized no-argument replay passed both fresh builds and all six tests.

No full linked executable, allocator/panic internals, recursive tree closure,
original types, all helper unwind data, foundation identity or gate completion
is claimed. Rust alloc compiler excerpts retain MIT OR Apache-2.0; new code
and prose are MIT. Next: place the actual same-build remove_kv_tracking and
its recursive edges, preserving this parent's complete exception comparison.
