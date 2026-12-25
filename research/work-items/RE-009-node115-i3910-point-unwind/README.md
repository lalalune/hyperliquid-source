# RE-009 #3910 · Archive point result unwind records

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f3a22efe1cad1572e33636ffed702d9aac77f43c` and the
[point result probe](../RE-009-node115-i3910-step2-a/). The earlier replay
used an observed exception table address to place the frame for the
792-byte destructor at 0x2a978d0. Can separate records determine both
data addresses without reading either interval?

## Evidence

Change types: non-ui

Proof of change: Two complete [data comparisons](candidates.json) for
storage's Rust core dependency match 212/212 bytes without masks. The
[derived payload](unwind.bin) concatenates the two compiler records
in the order below. All ranges are half-open ELF virtual addresses.
These sections have equal virtual addresses and file offsets.

| Record | Target interval | Unplaced equal | Placed equal |
| --- | --- | ---: | ---: |
| Frame description entry (FDE) | 0x1170ffc..0x1171074 | 109/120 | 120/120 |
| Language-specific data area (LSDA) | 0x256938..0x256994 | 92/92 | 92/92 |

Test results: [records.json](records.json) contains source and object
hashes, compiler sections and relocations, the index entry, neighboring
frames, preceding table, comparisons and controls. Both serial compilations
produced the same object. [offline.log](offline.log) records the replay.

Runtime logs: Only offline compilation and static parsing ran. No captured
program, generated application or chain activity was needed.

## Construction

[verify.py](verify.py) checks the digests of the
[point build driver](../RE-009-node115-i3910-step2-a/build.py) and
[frame linker](../RE-012-node115-i3921-snapshot-unwind/verify.py).
It uses the driver's Rust source composition and the linker's ET_REL
extraction, neighbor checks and placement routines. The script reads
neither probe's comparison records. The function address comes from the
point task caller analysis. Original type names and build settings
remain unverified.

The fresh function symbol and its two PC32 references identify the
compiler FDE and the unrelocated LSDA section. The independent
`.eh_frame_hdr` row at 0xbe4594 locates the FDE. Its physical neighbors
at 0x1170fa4 and 0x1171074 both reference the common information entry
at 0x103d604 and bound a 120-byte opening. Their code starts at
0x2a97740 and 0x2a97cd0 bracket the destructor. The compiler CIE agrees
outside the external personality reference. The CIE earns no credit.

The previous frame points to 0x256928. Its `ff ff 01 0a` header describes
ten bytes of call-site data following the four header bytes. Two alignment
zeros place the next table at 0x256938. The next physical frame points to
0x256994, exactly 92 compiler bytes beyond that start. The linker writes
the FDE's backward CIE distance at +4 and signed PC-relative fields for
the code and table at +8 and +17. The LSDA needs no rewriting.

The linker checks that no witness read touches either proposed interval.
Inverting all 212 target bytes together leaves the entire prediction
unchanged. Three witness mutations fail, as do 212 single-byte changes,
four shifted starts, four length changes and three shifted bindings.
The [124-byte variant](../RE-009-node115-i3910-step2-a/rejected-frame.json)
remains a failed comparison. It exceeds the observed frame opening by
four bytes. No trimming, code credit, owner change or gate change.

## Reproduce

From repository root on Linux x86-64 with Rust 1.95.0, Python 3.14.10 and
pyelftools 0.33, run the commands below. The build uses a single CPU,
16 final codegen units, checked overflow and ThinLTO. Scratch is confined
to `work/i3910-point-unwind/`.

```sh
p=research/work-items/RE-009-node115-i3910-point-unwind
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

The placements assume the caller-derived function address, the shared
Rust personality and contiguous compiler record order verified here.
The original linker order, full exception behavior and storage identity
remain open. Next check the receipt destructor's own neighboring frames
and whether its complete compiler section fits the observed extent.
