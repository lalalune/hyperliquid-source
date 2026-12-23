# RE-012 #3921 · fileSnapshot frame and exception table placement

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This independent MIT comparison extends the
[paired Rust evidence](../RE-012-node115-i3921-step2-b/) published at
`a6cdd992e62d9c791023905c0601014166bb3124`. That packet compared
compiler frame descriptions using the addresses stored in each target
frame. Can separate records determine the addresses without reading
any bytes proposed for comparison?

## Results

All 304 frame bytes and 108 exception table bytes agree with the
authenticated file. This covers six first-party Info API functions
identified in the paired work. Addresses are ELF VAs with exclusive ends.

| Rust operation | Function | .eh_frame | .gcc_except_table |
|---|---|---|---|
| Inner poll | 0x29799d0 | 0x115e0c4..0x115e0f0 | 0x2469b0..0x2469c0 |
| Constructor | 0x297ca50 | 0x115e960..0x115e98c | 0x246ca4..0x246cc0 |
| Outer poll | 0x297dfe0 | 0x115ed18..0x115ed64 | 0x246ed4..0x246f04 |
| Argument drop | 0x29ec020 | 0xd76ed0..0xd76ef0 | absent |
| Inner drop | 0x29ee240 | 0xd770b4..0xd770d4 | absent |
| Outer drop | 0x29efee0 | 0x1166c58..0x1166ca4 | 0x24d364..0x24d374 |

The code, both vtables, four dynamic relocation entries and resume table
remain in the paired evidence. This packet proposes none of those bytes.
It excludes the shared boxed-future helper at 0x29e1c90, whose frame is
already part of the unwind comparison at 0x1163730.

## Construction and checks

[verify.py](verify.py) imports the hash-pinned build driver and object
reader. It constructs two fresh archives from the existing Rust source,
with the original vendored libraries, Rust 1.95.0 ThinLTO and one CPU.
Only the new object supplies frame programs, lengths, compiler relocations
and exception table bytes. The driver reads neither the old comparison
records nor any prior linked body. Function placements come from the
paired code analysis and are external inputs.

1. The independent `.eh_frame_hdr` row gives a frame address for each
   function. The nearest lower and higher indexed frames in physical
   order must agree on their common information entry (CIE) and leave
   exactly the compiler frame length between them. Their code ranges
   bracket the compiler function. The compiler CIE matches the selected
   entry outside its external personality reference, where present.
2. For each function with a language-specific data area (LSDA), the
   preceding frame points to the preceding exception table. Its local
   encoding and four-byte alignment give the end. The following frame
   supplies an independent upper bound. The next table address minus
   the length of the complete compiler section must equal the predicted
   start. This parser covers these specific Rust encodings only.
3. The linker substitutes the backward CIE distance and applies the
   compiler's zero-addend PC32 references at +8 and, where present, +17.
   The LSDA sections have no relocations. All other bytes come directly
   from the fresh object. Every construction read is disjoint from every
   comparison interval. Inverting all 412 held-out bytes together leaves
   the reconstruction and its witnesses identical.
4. Comparison uses every file byte without masks. The controls reject
   14 changes to adjacent placement evidence, all 16 shifted frame
   bindings, each of 412 individual low-bit changes and both an extension
   and a truncation for every entry.

## Evidence

- Change types: non-ui
- Proof of change: [records.json](records.json) retains input and build hashes,
  source bytes and references, indexed rows, adjacent evidence, raw target
  and linked bytes, offsets and negative results.
- Test results: [offline.log](offline.log) records the two serial builds
  and all comparisons. [unwind.bin](unwind.bin) contains the derived data
  in the order given by [candidates.json](candidates.json).
- Runtime logs: only the offline builder and comparison ran. No captured
  executable, live request or network was used.

Run from repository root with the paired harness dependencies, Python
3.14.10, pyelftools 0.33, Capstone 5.0.7 and installed rustc 1.95.0.

```sh
set -eu
p=research/work-items/RE-012-node115-i3921-snapshot-unwind
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
```

The original generation added `--record`. Default replay verifies the
packet independently of registry order. This is a reference placement
for ten data intervals. CIE ownership, personality resolution, live
unwinding, handler behavior and whole-node identity remain open.
No code or milestone gate is advanced.
