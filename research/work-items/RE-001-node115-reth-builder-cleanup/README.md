# RE-001 #3929 · reth chain builder cleanup on node #115

Linux x86-64 ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b3639b395eeb181331be098b23b603548bc77782`. Foundation dependencies.
Do the eight previously unregistered reth-chainspec insertion helpers still
match when Rust owns their collections and generates their cleanup paths?

## Evidence

The [previous reconstruction](../RE-002-node115-dep-forks-reth-ethereum-forks-proof/)
at a3371218c6 matched the callers with opaque disposal. This packet adapts
its MIT condition and insertion code and reuses its static ELF checks.
The new probe in src/lib.rs models the two collections and optional prefix
and lets rustc emit their cleanup. The prior caller archive is an independent
comparison input. No linked operands are written into the new objects.

All coordinates are ELF VAs with exclusive ends. The empty-owner S3 rows,
.eh_frame_hdr entries, PC-relative FDEs, contiguous disassembly and object
symbol sizes agree. [records.json](records.json) lists every interval, symbol,
raw difference offset, relocation, destination, hash and archive offset.
The eight functions starting at 0x5bcc6c0 through 0x5bcce70 are ordered in
the log by insertion order. The enclosing call at 0x4345366 uses 0x64ea6f8
to enter 0x5bcc8d0. Seven GOT predecessors lead back to 0x5bcc6c0. All
16 direct inserts reach 0x5bd51a0, the hardfork name table and bounds
Location witness in the previous packet. Each caller has two unwind edges
to the following newly reproduced code.

* [0x5bce630, 0x5bce6f2) compares the first 16 bytes to little-endian
  2 at 0x452990. Equality skips the call at 0x5bce652 to 0x5bce4d0.
  The normal path drops the vector at +0x380 via 0x5bcf6e0, conditionally
  frees capacity times 72 via 0x64df4a0 (RELATIVE to 0x635de30), then
  jumps to 0x5bd2f30 for the tree at +0x398. A prefix unwind reaches
  0x5bce700 at 0x5bce6a6.
* [0x5bce700, 0x5bce774) performs this cleanup on the 48-byte suffix.
  Both bodies retain the zero-capacity bypass and the vector-unwind
  deallocation and tree cleanup, resume PLT 0x63f0a50 and double-panic
  slot 0x64df4c0.

The observed niche, offsets and destructor calls fit Option of a genesis
record with an Option<u128> at zero, then a vector of boxed trait objects
paired with 56-byte conditions and a map from borrowed names to conditions.
Debug is a representative fat pointer. Original trait, vtables, field names,
prefix internals and concrete types remain unverified. The vector and tree
helper bodies also compare equal outside relocation fields in this build
(235 and 849 bytes). They are controls only, with their own relocation
destinations unchecked and no new registry entries.

## Reproduce

Linux AMD64, cargo and rustc 1.95.0, GNU ar 2.42, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. The locked probe uses tikv-jemallocator
0.6.0, release opt-level 3, overflow checks, 16 codegen units and Cargo
lto=false. This is a library build without a final link or execution.
From repository root with the locked crates cached, run

```sh
p=research/work-items/RE-001-node115-reth-builder-cleanup
python3 -B "$p/replay.py" --check work/fork-a >work/fork-a.log
python3 -B "$p/replay.py" --check work/fork-b >work/fork-b.log
diff -u "$p/offline.log" work/fork-a.log
diff -u work/fork-a.log work/fork-b.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation used --record then --register in place of --check, followed by
make catalogue. Registration uses the repository upsert helper for the
vendored-crates and rust-core shards. The eight callers retain dependency
attribution and the two generated drop bodies count as rust-core.

## Results and limits

[Offline log](offline.log) and objects.bin reproduce across builds.
10/10 windows qualify, 0/10 match raw. 2,225/2,481 bytes match raw
and 2,089/2,089 outside 98 four-byte PC32, PLT32 or GOTPCREL fields
with -4 addends. All 98 destinations are checked separately. The 2,171
caller bytes match the previous unlinked archive exactly. With one codegen
unit an earlier probe inlined different portions of the drop path (92
and 200 bytes). Flipping the builder prologue, redirecting the prefix
cleanup displacement or shortening the body by one byte each fails replay.

The predecessor, insert and prefix internals remain probe boundaries.
No claim about linked placement, LSDA or CFI equality, fork source revision,
full dependency graph, runtime behavior or component identity. Next resolve
the nested 348-byte cleanup at 0x5bce4d0. No gate change.

## Catalogue prerequisite on rebase

At 49164dcff8, make catalogue stopped on the missing evidence_sha256
entry for RE-004-i3908-a-perp-amounts/records.json. Two existing assets
windows reference that file. Its unchanged contents passed the original
MANIFEST.sha256 (4c6f8e7c104391518f3ba0123237d2e5ed56ecb83934c0bfe6dbefb3bfd269df).
The registry helper vaults_registry_i3925.replace_windows with an empty
window list restored only this missing digest so these comparisons could
be catalogued. No assets window or source evidence was changed.
