# RE-001 · Nested optional buffers in node #115

Foundation, rust-core, #3906. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question

Can ordinary Rust drop glue explain the order of four sized releases and
two interleaved tag checks, including the two longer entries that test a
third tag? The [ten FDEs](starts.txt) were outside the registered union
at 68365731c. The [residual twin census](../../../RE-001-node115-residual-twin-classes/)
and [owner inventory](../../../RE-001-node115-function-owners/) already
reference some entries. Caller attribution does not determine Rust types.

## Evidence

The [probe](probe.rs) reuses the [buffer study](../vector-branches/)
allocator ABI. Selection, offsets and element sizes were target-informed.
Each Pair declares the outer buffer first. In this build that field sits at
+136 and the optional Inner at +0. Its second buffer sits at +40.
UnsafeCell keeps the buffer niche out of the enclosing layout decision.
The probe checks the offsets at compile time. These are representative
layouts. The original types, use of interior mutability, caller ownership
and whole-node link remain unknown.

| Pair starts | Order of capacity loads | Tag offsets | Plain FDEs | With outer check |
| --- | --- | --- | ---: | --- |
| 48, 336 | 184, 88, 472, 376 | 48, 336 | 4 | 0x594a010 |
| 56, 352 | 192, 96, 488, 392 | 56, 352 | 4 | 0x594bee0 |

All offsets are decimal bytes. Each nonpositive capacity skips a release.
Each inner tag equal to two skips its nested buffer check and release.
The outer check in the two 149-byte functions jumps directly to POP and
RET. The 140-byte and 149-byte compiler sections within each layout are
identical after the initial PUSH and the extra nine-byte test and branch.
The [log](offline.log) records every conditional target and displacement
offset. Each of the four releases per FDE scales capacity by 32 and loads
the pointer eight bytes after capacity. Three calls precede a tail jump.

## Controlled rebuild

The default build roots Chain with a plain u32 header and separately roots
Option of a Chain with a two-variant Flag. With --cfg shared both roots use
the Flag version of Chain. The optional destructor then becomes a ten-byte
comparison, conditional jump and return. Its PLT32 symbol leads to the same
140-byte body. This explains why a related compiler instance can have the
right behavior and the wrong extent. The two short sections and relocations
are retained as controls in [records.json](records.json) without credit.

The ten-way comparison uses four unmodified compiler sections (578 bytes). Of 1,418
compared bytes, 1,298 match directly including 40 coincidentally equal field
bytes. All 1,258 bytes outside the forty GOTPCREL fields agree. No complete
FDE is raw equal. Each slot resolves separately to 0x64df4a0, the unique
relative relocation with addend 0x635de30. No release operand enters the
archive. A skip mutation fails masked comparison. A slot mutation survives
masking but fails destination validation.

## Registry reconciliation for #11456

Commit dd5460f05e independently registered 0x5947070, 0x594a010,
0x594ac40, 0x594b2c0 and 0x594c490 during review. All five match the
same complete extents, compiler bytes and target hashes here. They
keep their original registrations. This shard adds only 0x5945b10,
0x59485b0, 0x5949290, 0x594af20 and 0x594bee0. Together they cover
709 bytes with 649 raw equal and 20 checked GOTPCREL fields.
The probe, compiler archive, ten comparison records, original controls
and offline output remain unchanged. The test reads both compiler archives.

## Replay

From the repository root with Capstone 5.0.7, Python 3, rustc 1.95.0 and
x86_64-unknown-linux-gnu std. No captured code is executed.

```sh
make fde-index
n=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/nested-buffers
python3 "$n/verify.py" >work/nested-buffers.log
cmp work/nested-buffers.log "$n/offline.log"
(cd "$n" && shasum -a 256 -c MANIFEST.sha256)
python3 -m unittest discover -s tests -p test_foundation_nested_buffers_115.py
python3 tools/byte_window_overlaps.py
make catalogue-check
```

The optional --emit flag regenerates the archive, records, shard and pins.
Run make catalogue after regeneration.
