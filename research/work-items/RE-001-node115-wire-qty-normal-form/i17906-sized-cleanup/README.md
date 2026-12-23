# RE-001 #17906 · Does WireQty cleanup share the allocator's fast-path storage?

Assets / foundation. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d27ae0535c8db7018bc348d2ebb2034ebe482ab2. Static only.

## Reproduce

Use the two offline locked RE-004 builds sp1 and sp2 from
../i17906-allocator-dispatch/build.sh with rustc 1.95.0 (59807616e),
Ubuntu GCC 13.3.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
From the repository root with those outputs in work/i17906 run

```bash
p=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-sized-cleanup
python3 -B "$p/cleanup.py" >work/i17906/cleanup && diff -u "$p/raw.txt" work/i17906/cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The LSDA comparison in ../i17906-unwind-routing stopped at the indirect
cleanup call. At ELF VA 0x41c5b61 the landing pad loads capacity from
rsp+8 into RSI. Zero skips the call. Otherwise RDI gets the pointer at
rsp+16 and EDX is cleared. FF15 at 0x41c5b75 resolves via RELATIVE
slot 0x64df4a0 to 0x635de30. The tail E9 at 0x635ded0 leads to
0x635c6d0. See raw.txt for the bytes, FDEs, hashes and all direct edges.

The first three fallback conditions are size above 4096, nonzero flags
and page-aligned pointer. Even with zero flags a small size alone cannot
establish fast-path use. The page test is at 0x635de49. Both this free
path and malloc at 0x6355830 use (size+7)>>3 to index bytes at 0x67277c0
and use that class to index 8-byte sizes at 0x6727a00. The linked symbol
sizes are 513 and 1856 bytes. Both target addresses are in .bss, whose
initialized runtime contents remain unknown.

The signed TLS operands agree within each image. The target uses -4264
and each linked image uses -2680. With aligned PT_TLS memory sizes 4480
and 2712 this selects offsets 216 and 32. The 2632-byte initializer
at 0x63f2c78 matches both linked initializers byte for byte. The two
paths use different accounting pairs (+0x338/+0x340 and +0x348/+0x350)
but share the bin head at +0x360 with 24-byte class stride.

## Implementation and comparison

Both builds give 157/165 raw for _rjem_sdallocx and 5843/5973 for
_rjem_je_sdallocx_default. These are complete FDEs. All 5834 positions
outside the 76 four-byte fields match. The dispatch packet's pinned
RE-002 record and fresh PIC object checks supply exact relocation lists
(types 2, 4, 22 and 42). All 31 direct transfers resolve per image.
Changing either table reference or TLS operand by one survives masking
and fails the shared-address check. Reversing the page branch fails
the unmasked code check. No target or harness execution.

## Limits

Existing jemalloc and TLS comparisons cover these bytes. No registration
or gate requested. The additional result binds cleanup and growth in the
same WireQty builds. Dynamic state, indirect targets, whole-node identity
and hosted verification remain open. Next trace the initialization writes
to both size tables before assigning concrete classes.
