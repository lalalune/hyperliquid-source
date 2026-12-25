# RE-009 #3910 · Which listing cleanup can unwind into the I/O drop?

Storage, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e34e06e9ad9ac4749d3e3cadcfc6e8cda10c2e8e. Linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: [Selector receiver](../selector-receiver/README.md)
identifies the directory failure and [listing drop](../../RE-009-node115-checkpoint-scan-errors/listing-error-drop/README.md)
compared slot zero alone. Follow constructor 0x14cc070 to table
0x63fa3a8. Slot zero at 0x14cb850 calls LazyLock drop at 0x14cb861.
The LSDA sends that failure to 0x14cb886, which passes base+56 to
0x14c4d00. The normal call at 0x14cb86a lands at 0x14cb89a on
failure and frees the outer 64 bytes. Failure during the second
call at 0x14cb88d takes action 1 to panic at 0x14cb894.
Table +32 at 0x14cbce0 has only the LazyLock protection and skips
the inner drop. This is a sibling method, with no selector call claimed.

At 0x14c4d00 only low bits 01 reach the custom representation.
The indirect drop at +65 has protection [+62,+67) landing at +138.
Zero size skips payload deallocation. The outer custom allocation
uses 24 bytes. Dynamic receivers remain unknown. The two outer
calls select the same promoted 209-byte symbol. A separate local
173-byte instance with the same Rust name failed unique name selection.

## Reproduce

Test results: Linux x86-64, Python 3.12.3, rustc 1.95.0 LLVM 22.1.2.
Run from root with offline Cargo cache. The optional build argument
accepts the existing drop-frames build directory with both dependency
trees. Uses its updated lock, the scan-errors manifest, anyhow 1.0.86,
tikv-jemallocator 0.6.0 and the independent listing-error-drop/listing.rs.
Two fresh ThinLTO object emissions against cached dependency builds
agreed. No captured execution.

    set -o pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-calls/listing-frames
    bash "$q/build.sh" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Runtime logs: [offline.log](offline.log) includes both byte streams,
hashes, differing offsets, RELA offset/kind/addend and ordered destinations.
Three complete FUNC/FDEs, zero raw matches, three relocation-only matches,
zero unequal. 320/382 raw bytes, 318/318 outside sixteen four-byte
PLT32 or GOTPCREL fields. All 382 match after placing observed targets.
No masking after placement. Shared CIE at 0x103d604 and FDEs at
0x1047800, 0x1047860 and 0x10471ac use the [same placement](../drop-frames/README.md).
All 268 unique exception bytes including 56 raw LSDA bytes agree.
650 individual byte mutations and 12 placement shifts rejected.

## Limits and controller handoff

Review 0x14c4d00 (Rust drop glue) and 0x14cbce0 (anyhow 1.0.86)
against existing dependency registrations before counting. Retain
0x14cb850 once. No independent layout, whole dependency or gate claim.
Next compare allocation failure in the constructor with stack cleanup.
