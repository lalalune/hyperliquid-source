# RE-009 #3910 · Who owns the listing error during failed conversion?

Storage, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base abadb5af64dbf2ad91d6aaf6f8e1b3245336e476. Linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [listing receiver](../listing-frames/README.md)
handles an already allocated object. The [foundation reader](../../RE-001-node115-foundation-modified-time/README.md)
had earlier code comparisons. Here the same compiler object ties
the pre-allocation paths to the six installed receiver symbols and
reproduces three complete exception records.

The wrapper at 0x1501290 calls 0x14cc980 at +187. The From LSDA
protects [+13,+24) through backtrace capture. Its landing +73
drops the I/O value via 0x14c4d00. The constructor call at +62
lies in the zero-landing interval [+24,+76). The constructor
0x14cc070 protects [+103,+119) through handle_alloc_error,
landing at +121 and calling 0x14c5540 at +127. This stack cleanup
tail-jumps at +36 to the I/O drop on base+56. LazyLock drop
failure at +17 instead lands at +41 and calls the I/O drop at +51.
No 64-byte free in the stack helper. The respective action-1
landings at +94, +140 and +64 reach panic_in_cleanup.
These are static paths. No assumption that allocation failure
returns or unwinds in a deployed process.

## Reproduce

Test results: Python 3.12.3 on Linux x86-64. Use the sibling
[build](../listing-frames/build.sh) with its offline lock, independent
listing.rs, rustc 1.95.0 LLVM 22.1.2, ThinLTO and two units.

    set -eo pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-calls/listing-conversion
    p=$(mktemp -d work/listing3910.XXXXXXXX)
    bash "$q/../listing-frames/build.sh" "$p" | diff -u "$q/../listing-frames/offline.log" -
    python3 -B "$q/conversion.py" "$p"/{a,b}/listing | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Runtime logs: [offline.log](offline.log) contains complete compiler and
target bytes, raw differences, RELA triples and destinations. Two builds
agreed and a second pair reproduced the log. Three FUNC/FDE comparisons,
zero raw, three relocation-only, zero unequal. 253/316 raw, 252/252
outside sixteen four-byte PC32, GOTPCREL and PLT32 fields. All 316
match after placement. With the sibling CIE placement, 248 metadata
bytes match including the same 32-byte CIE and 84 raw LSDA bytes.
564 byte changes and 12 address shifts rejected.

## Data and limitations

Constructor PC32 at +8 selects a zero-filled 48-byte compiler section
with six R_X86_64_64 entries at offsets 0 through 40 in steps of eight.
All six placed function bodies agree across 232 bytes. Their addresses
reproduce the RELATIVE-resolved table at 0x63fa3a8. Each neighboring
slot substitution fails. The downcast reads the exact 16 compiler bytes
at 0x451540 and rejects boxed ID 0x4511e0. Existing boxed ID mismatch
remains open. Table comparison uses resolved pointers and observed
placements. Count repeated methods and CIE only once. No new registry
or gate request. Next compare the LazyLock backtrace cleanup and its
panic data reached by both stack and heap destructors.
