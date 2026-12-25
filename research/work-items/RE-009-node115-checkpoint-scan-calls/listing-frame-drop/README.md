# RE-009 #3910 · Listing error frame release on normal and cleanup paths

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9944cb895afaebbd1f3e209dae0548fe96ae66ce. Linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [LazyLock comparison](../listing-lazy/README.md)
left four frame calls open. The same promoted BacktraceFrame drop
symbol is referenced by all four PLT32 relocations. Calls at 0x155399d,
0x15539cd, 0x1553a3d and 0x1553a5d reach [0x1538cb0,0x1538d6a).
The two cleanup sites are static edges only. This callee has no LSDA.

The frame fields at +32/+40/+48 behave as capacity, pointer and length.
Zero length branches to +139, retaining the capacity test. For each
72-byte entry, negating the word at entry+32 skips the +83 call on
overflow (high bit alone) or no carry (zero). Otherwise entry+40
provides its pointer. The tag at entry+0 skips the other release for
two. Zero uses the byte count at entry+8 directly, other remaining
values double it. Both paths skip zero counts and use entry+16 as
pointer for the +50 call. Both calls use r13 loaded at +29. Nonzero
outer capacity tail-jumps at +170 with size 72 times capacity. Both
GOT references select 0x64df4a0, RELATIVE to 0x635de30. Field roles
are inferred from the machine code. No assumption about valid tags
beyond observed branches or about dynamic allocator behavior.

## Reproduce

Test results: From root on Linux x86-64 with Python 3.12.3 and the
[offline locked build](../listing-frames/build.sh), rustc 1.95.0,
LLVM 22.1.2, two units and ThinLTO. Both listing builds agreed.
Reused their compiler objects after the parent replay.

    set -eo pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-calls/listing-frame-drop
    d=$(mktemp -d work/listing3910.XXXXXXXX)
    bash "$q/../listing-frames/build.sh" "$d" | diff -u "$q/../listing-frames/offline.log" -
    python3 -B "$q/../listing-lazy/lazy.py" "$d"/{a,b}/listing | diff -u "$q/../listing-lazy/offline.log" -
    python3 -B "$q/frame.py" "$d"/{a,b}/listing | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Runtime logs: [offline.log](offline.log) retains complete bytes, hashes,
differences and relocation triples. One complete function, zero raw,
one relocation-only, zero unequal. 178/186 raw and 178/178 outside
two four-byte GOTPCREL operands. All 186 match after placement.
24 raw CIE bytes at 0xca6ed8 and 76 FDE bytes at 0xcb4cc4 agree after
placing the CIE distance and PC32 initial location. 286 single-byte
mutations and three shifted targets rejected.

## Limits

Controller candidate 0x1538cb0, shared core drop glue of a std type.
Deduplicate dependencies and common CIE. No link-layout prediction,
target execution, registry or gate change. Next trace the capture side
of the listing conversion at 0x5c8afb0 to its frame population path.
