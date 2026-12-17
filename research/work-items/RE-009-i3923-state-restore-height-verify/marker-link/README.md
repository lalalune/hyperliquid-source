# RE-009 #3923 ABCI checkpoint marker formatter linkage

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 032dcdc728070efc9ea050cee973f3eaa17ff1e7. Rust implementation
84bcb3156c988dc693d7966cee8d6b2e7125248e in src/node115-abci/src/state/restore.rs.
No dependency changes. Comparison only, no execution of captured code.

## Evidence

Change types: non-ui

Proof of change: ../marker established normal rendering using symbolic
numeric calls. Here the same independent Rust probe produces all three
complete formatter functions including alternate branches. The error
Display FDE at 0x5c3ee30 passes the marker formatter via RIP-relative
LEA at 0x5c3eec8. See ../marker/offline.log for target instructions and
../rmp-detail/offline.log for the parent. The parent was compared
separately in RE-009-node115-stored-archive-errors.

Runtime logs: offline.log contains source bytes, original relocation
rows and destination assignments. results.json gives complete ELF VA
bounds, hashes and [offset, kind, source reference VA, assigned VA].
placed.bin is the compiler output at those assignments for registration.
All ranges are half-open. Both sides have matching .eh_frame extents
and the compiler symbols have the same sizes.

| Target VA | placed.bin offset | Raw equal | After placement | rel32 fields |
|---|---:|---:|---:|---:|
| 0x5c3e4f0..0x5c3eab6 | 0 | 1284/1478 | 1478/1478 | 50 |
| 0x5c3eac0..0x5c3ec00 | 1478 | 294/320 | 320/320 | 7 |
| 0x5c3ec00..0x5c3ed30 | 1798 | 278/304 | 304/304 | 7 |

No masks. Replay writes only the compiler's retained PC32, PLT32
and GOTPCREL fields using destination minus field end. The literal
layout comes from target xrefs and the RE-002-node115-wave20-num-fmt-link
digit witnesses. All literal contents are compared. All 225 compiler
.rodata jump entries preserve their offsets into the formatter at the
new base, matching all 900 bytes at 0x943edc. Four direct calls resolve
to the two compared helpers. The 0x64078f8 PadAdapter vtable header
matches and three relocated slots plus the pad_integral GOT slot at
0x64dfa00 resolve to registered target bodies. These bindings check
compiler name and extent and registered target hash. They do not
independently compare the four method bodies here. The writer supplied
by the caller remains dynamic. Addresses describe this placement only.

Test results: Run from repository root on Linux x86-64 with Python 3.12.3,
GNU nm/readelf 2.42 and rustc 1.95.0 with LLD 22.1.2. The replay uses
rustc +1.95.0 --edition=2024 -O -C lto=thin -C codegen-units=1
-C link-arg=-Wl,--emit-relocs on ../marker/probe.rs twice in temporary
storage. Both ELFs were identical. Exploratory fat LTO had different
lengths (1438, 349, 333) and is excluded. No original profile claim.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/marker-link
    python3 $P/replay.py >work/mab-link.log
    cmp $P/offline.log work/mab-link.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    python3 $P/../marker/replay.py | cmp - $P/../marker/offline.log
    make verify catalogue-check

Both make checks passed on base. Replay rejected a table bit flip,
three opcode flips, three displacement flips and routing a signed call
to the unsigned helper. No integrated decode or error writer claim.

## Controller handoff

Consider the first two rows only (1798 bytes) as shared dependency
windows under rust-core, allocated to ABCI. The first is a reference
Debug specialization over the reconstructed MessagePack marker enum.
The second handles a signed byte. Original type names remain inferred.
The third is already node115-w20-unattributed-b-5c3ec00. No registry
edit or gate request. Next trace the IO error display path at 0x5ca84b0.
