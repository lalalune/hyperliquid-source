# RE-009 #3910 · Storage B-tree bulk insertion

This packet resolves four existing Storage `rust-alloc` windows on Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The code denominator stays
unchanged. The twelve new metadata intervals are specific to these four
functions. The result leaves the first-party Storage gates open.

## Observations

| Start | Fresh object raw | Previous raw | Placed raw | FDE | LSDA | Search entry |
| --- | ---: | ---: | ---: | --- | --- | --- |
| `0x1d37f40` | 1,595 | 1,679 | 1,733 | `0x10ad24c` | `0x1c60e4` | `0xbb652c` |
| `0x3577e30` | 1,594 | 1,678 | 1,733 | `0x11e7a78` | `0x2b5e90` | `0xbfd23c` |
| `0x4ce0120` | 1,594 | 1,678 | 1,733 | `0x12effac` | `0x3732b4` | `0xc544ac` |
| `0x4d0be50` | 1,594 | 1,678 | 1,733 | `0x12f1940` | `0x374818` | `0xc5471c` |
| **Total bytes** | **6,377** | **6,713** | **6,932** | **336** | **352** | **32** |

Each complete 1,733-byte Rust `bulk_push` object has 35 PC-relative
four-byte fields with addend −4. All 6,372 bytes outside those fields
match before placement. The earlier [wave 3](../RE-009-i3910-storage-relocations-wave3/)
and [wave 4](../RE-009-i3910-storage-relocations-wave4/) comparisons
left 14 such fields per window. Resolving all 56 remaining fields removes
224 masked bytes and gains 219 raw-equal bytes. All 6,932 text bytes and
720 metadata bytes now compare directly with zero masks.

[The probe](probe.rs) uses the existing MIT
[B-tree harness](../RE-009-i3910-storage-residual-rebuilds/harness/btmap/src/lib.rs)
with a three-variant key and an Arc payload whose destructor may unwind.
The [build log](build.log) records Linux x86-64 rustc 1.95.0, LLVM 22.1.2,
checked overflow, 16 codegen units, ThinLTO and the original harness's
unused-import warning. The build reused the allocator dependency from a
serial offline [snapshot-vectors](../RE-009-i3910-a-snapshot-vectors/)
build. Neither executable was run.

[The extraction](capture.py) saves the pre-link ELF STT_FUNC bytes,
RELA names, fields and addends, constant bytes, CIE, FDE and complete LSDA
in [compiler.json](compiler.json). [The replay](replay.py) constructs
[placed.bin](placed.bin) and [frames.bin](frames.bin) from those inputs.
[The comparison](comparison.json) records all bindings, unplaced and
prior difference offsets, raw results and rejected alternatives.
`records[].source_offset` indexes text and `data[].source_offset` indexes
metadata. [The offline log](offline.log) records a replay on a static
reader with the same target digest.

## Inference and controls

The predictor removes all four target bodies, their FDE lookup rows,
FDE bytes, exception tables and header entries at the same time. It clears
the parsed-frame cache. Existing extents locate the redactions. The
predictor must reproduce the same bytes and witnesses under both
`0x55` and `0xaa` fills. It reads historical candidates and compares
against the held bytes only after both predictions are complete.

1. Four 370-byte outside FDEs match the fresh `from_iter` template outside
   its own RELA fields. The call at +0xb5 identifies a held entry. The
   calls at +0x14a and +0x15f agree on the associated vector drop. A
   separate 1,212-byte builder at `0x38b3ad0` uses +0x1d3, +0x404 and
   +0x44a respectively. Every 240-byte vector drop must match its whole
   Rust template when given the Arc GOT slot from its load at +0x31.
2. A full outside FDE scan identifies four candidates each for the
   90-byte sorted iterator drop, 224-byte consuming iterator drop and
   32-byte option drop. The 90-byte helper calls the consuming iterator
   and option drops directly. Each group must place completely with exactly
   one caller-derived Arc slot. For the two compatible groups per entry,
   the chosen group must be nearer by each of the three helper addresses
   independently. All four assignments must be distinct. This locality
   assumption applies only to this link.
3. The compiler emitted three assertion strings and four source
   locations in `alloc/src/collections/btree/node.rs`. There are 9, 11
   and 1 copies of the strings and 9, 11, 13 and 14 copies of the
   locations. Each location must have the correct length, line, column
   and dynamic path pointer. The nearest complete outside reference set
   on each side must select the same seven addresses. The immediate
   predecessor of `0x3577e30` lacks one pair, so the second predecessor
   supplies that complete set. All selected strings, file bytes and
   location records already have data coverage.
4. Seven disjoint, previously linked witnesses for allocator, panic and
   personality routines must match their whole FDEs. Unique RELATIVE
   slots, the named memcpy and memmove GLOB_DAT entries and the
   `_Unwind_Resume` JUMP_SLOT and PLT stub supply common bindings.
   The comparison lists each source file, offset, length and digest.
5. For each function the adjacent outside FDEs bracket 84 bytes and
   agree on the CIE. The preceding LSDA's decoded length rounds up to
   a four-byte boundary, leaving exactly 88 bytes before the next LSDA.
   The generated LSDA carries 13 call sites, 85 parsed bytes and three
   alignment bytes. The CIE is checked after placing its personality
   reference. The FDE receives the CIE distance and the text and LSDA
   displacements. Sorted outside starts plus the caller-derived starts
   give the header rank and two data-relative search fields.

| Held entry | Caller(s) | Arc slot | Sorted iterator | Consuming iterator | Option |
| --- | --- | --- | --- | --- | --- |
| `0x1d37f40` | `0x23b0180` | `0x64e2100` | `0x1c59cb0` | `0x2823df0` | `0x1c55fd0` |
| `0x3577e30` | `0x38b3ad0` | `0x64e20f0` | `0x34a8c00` | `0x3d617d0` | `0x34a4f00` |
| `0x4ce0120` | `0x5165970` | `0x64e20f0` | `0x4c2ebd0` | `0x59d27d0` | `0x4c2b070` |
| `0x4d0be50` | `0x5162610`, `0x5168300` | `0x64e2100` | `0x4c2f390` | `0x59cff90` | `0x4c2b8e0` |

All 260 incorrect alternatives still qualify under the prior masks.
Raw comparison rejects all three wrong helper groups, the other Arc
slot and 61 wrong duplicate constant addresses per window. Additional
controls reject a damaged caller edge, a damaged helper edge, a held
witness, shifted FDE and LSDA gaps, malformed field type, width and
addend, opcode damage and a one-bit flip at every one of the 7,652
compared byte positions.

## Reproduction and scope

From the repository root, use Python 3.10 or newer, Capstone 5 and
pyelftools. The optional recompilation needs Linux x86-64, Rust and
Cargo 1.95.0 and the offline vendored build prerequisites.

```sh
d=research/work-items/RE-009-i3910-hub-link
python3 -B "$d/replay.py"
python3 -B "$d/capture.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

For a cached allocator use `capture.py --deps PATH_TO_RELEASE_DEPS`.
The optional `--record` flag on each script regenerates its outputs.
The raw equality here is conditional on the stated compiler, outside
witnesses and placement assumptions. The two Arc slot targets at
`0x1697d00` and `0x1697b60` identify different cleanup paths. The
probe does not establish their payload semantics or the application's
original type names. The shared CIE, personality slot and dynamic
binding tables have no new attribution here. No checkpoint format,
first-party implementation, runtime behavior or whole-ELF equivalence
follows from these four dependency windows.
