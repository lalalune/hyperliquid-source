# RE-012 · Iterator cleanup and the two writer guards

Transport #3911, rust-core cleanup model. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout dd2f2e06a85fea2d88815b75da932743a0de2825.
All addresses are ELF virtual addresses.

Which paths reach the [previously compared writer](../RE-012-node115-node-runtime-rejection-task/README.md)
at 0x4c321d0 when dropping a remaining row can unwind?

## Evidence

| FDE start | Bytes | Raw equal | Equal outside fields | Result |
|---|---:|---:|---:|---|
| 0x4c2f4a0 | 107 | 86 | 83/83 | Relocation qualified |
| 0x59d1b60 | 226 | 203 | 198/198 | Relocation qualified |
| 0x4c2b990 | 57 | 49 | 47/49 | Unmatched |

At 0x4c2f4a0 the first call passes object+248 to 0x59d1b60. That loop
advances 248 bytes per row and scales capacity by 248. The normal
row tail at +32 goes to 0x59538f0. Its LSDA row 4e 05 9b 01 00 selects
+155 on unwind from the +78 call. Remaining rows then go through
0x5945d60 before the buffer release and resume.

The outer LSDA row 0e 05 52 00 maps the +14 call to +82. Its pad calls
0x4c2b990 with the original address. A second caller at 0x4caf142
passes RSP+64 from the pad at 0x4caf13a. Both the outer normal path
and the separate cleanup test the word at +8, skip the buffer free
for zero and tail-call the writer at object+32 on the active path.

The [probe](probe.rs) reproduces the normal guard. The cold copy differs
at +6 and +17. Its JG compares against signed MIN+1. The compiler emits
JGE against MIN+2. Consecutive integer thresholds give the same predicate
for every signed 64-bit input. The test checks both endpoints and adjacent
values. Both bytes remain unmasked. Next isolate the compiler lowering
that selects the strict comparison.

[Records](records.json) retain all 15 four-byte fields with addend -4,
including direct calls, tail jumps and indirect slots. The [replay](offline.log)
checks their destinations separately. Single-byte mutations of the two
qualified bodies fail comparison or edge validation. Of three functions,
zero are raw equal, two qualify after relocation and one remains unmatched.

The writer and row tail are distinct stand-ins with opaque potentially
unwinding calls. Their internals and the original task type are unproven.
No downstream body or gate credit. The active vector must have valid
storage and the probe assumes one-time consumption. Static comparison only.

Registry note (2026-12-23). 49dde1db17 replaced the registered comparison of
0x4c2b990 by the complete one of
[RE-002-node115-i11390-a](../RE-002-node115-i11390-a/README.md), whose cold active
branch compiles to MIN+1 and JG (49/49 outside its two fields, 51/57 raw). The
near match above stays in this packet's records. verify.py requires the
registered body to match #115 outside its relocations.

## Reproduction

From repository root with pinned node and FDE index, Capstone 5.0.7
and Rust 1.95.0 targeting x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-012-i3911-writer-iterator-cleanup/verify.py
    PYTHONPATH=tests python3 -m unittest test_writer_iterator_cleanup_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier uses O3, ThinLTO, overflow checks and one codegen unit.
It reads the unlinked object without executing the probe or captured code.
