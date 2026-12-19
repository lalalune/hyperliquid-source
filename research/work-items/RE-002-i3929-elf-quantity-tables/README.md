# RE-002 #3929 · 45 quantity vtables across MessagePack and JSON

RR04, assets quantity codecs. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial probe base 8fd44d014f, family replay base 8601f56194. All addresses are ELF VAs with exclusive ends.
Static analysis only. Which quantity visitors share formatter code and
which type does each relocated method actually name?

## Family comparison

[family.sh](family.sh) also compiles the RE-004 private quantity
harness in a fresh tree with its locked dependencies, 64 units and
ThinLTO. The sole Rust edit gives the empty suffix a const name so
it remains a format argument. The checker uses the first module of
that build. It follows each object's +24 absolute relocation to an
Expected formatter and reads its compiled template. The source of
the raw table bytes in the D lines is the relocatable Rust object.

Of all RELATIVE slots in .data.rel.ro, 146 point to starts of 141-byte
FDEs. For 45 slots, **all seven** formatter candidates fit the whole
function outside their seven compiler fields. At each of those 45,
exactly one candidate matches the template at field +37, including
the primitive, type name, length markers and terminator. A one-byte
shift fails. The empty suffix pair at +13, Display body at +25,
format_inner and sdallocx GOT references and unwind PLT also agree.
This selects 21 distinct formatters. No claim about unrelated vtables
or methods of a different extent.

| Type | Tables | Example table | Formatter VAs |
|---|---:|---|---|
| NtlPriv | 12 | 0x644f818 | 0x2d4a440, 0x4229540, 0x4d9c0a0 |
| NtliPriv | 9 | 0x642e358 | 0x2420340, 0x4229280, 0x51ada40 |
| PxPriv | 9 | 0x642e378 | 0x2420690, 0x3c4cea0, 0x50d9120 |
| SzPriv | 6 | 0x6482f58 | 0x2c7cd80, 0x4229370, 0x50d9290 |
| SziPriv | 3 | 0x6431d70 | 0x25ebbb0, 0x4229970, 0x51ad530 |
| WeiPriv | 3 | 0x649a878 | 0x25eba20, 0x4228e40, 0x4d9c730 |
| BigNtlPriv | 3 | 0x6482bd8 | 0x25eb5f0, 0x4228fd0, 0x50d8f90 |

Scanning .text for seven-byte RIP-relative LEAs and requiring Capstone
instruction boundaries in FDEs finds 380 references. This misses other
address forms and code without FDEs. Each xref line gives table, site,
instruction bytes, FDE start, size, displacement offset and candidate
sections with destinations in relocation order. The consumer lines
identify those sections. F lines give start, end, FDE, frame result,
source and target hashes, raw-equal count, field count and four-byte
offsets. Ambiguous matches are retained, including StrRead and SliceRead.

* 312 distinct full visitors match outside 1,587 fields. The raw count
  is 42,979/49,029 and the unmasked count is 42,681/42,681. This covers
  240 MessagePack type errors, 45 MessagePack sequences and 27 JSON
  sequences. The 333 visitors and formatters together have 324 equal
  frames and nine padding differences in this build. The sequence
  visitors and formatters overlap the separate reader comparison below.
* MessagePack type errors use GOT 0x64dfed0 to 0x5c4f380 and the same
  compiled template at 0x44f07a. The sequence readers split by primitive
  at +249. Signed uses 0x64e2570 to 0x3433aa0 (12), unsigned uses
  0x64e2580 to 0x348e980 (24), and nonzero uses 0x64e2588 to
  0x33cb6f0 (9). These are observed destinations. The helper bodies
  and transitive edges are outside this second comparison.
* Field +108 in those 45 readers selects three compiled 24-byte short
  read error objects at 0x641ccb0, 0x64622f0 and 0x6497718, 15 uses each.
  Their first words relocate to the same 27 bytes, “failed to fill whole
  buffer”, followed in each object by length 27 and word 37. These
  already had evidence in the audit.
* The other 68 references are in 32 larger readers. The first probe
  below covers 28 sites in 14 readers. The 40 sites marked open in 18
  readers are xref evidence only here. In particular 0x269c160,
  0x269c7a0 and 0x269ce60 all select PxPriv, as do 0x3f0f350,
  0x3f0fac0 and 0x3f10130. The tables alone cannot distinguish
  their public wrappers.

The union across both builds is **63 distinct RELRO objects**, 1,872
raw-equal bytes including 504 zero slot bytes with checked RELATIVE
addends. The 45 tables include all 14 below. Of the 63, 57 had zero
compared bytes in the historical audit (1,728 including 456 slot bytes).
The addends are target placements checked against the source referents.
No final linked addresses were predicted. No data or code window is
added and no gate changes. The totals describe this comparison only.

## Fourteen unsigned JSON reader paths

Each row has a direct caller. [The log](offline.log) gives the caller
FDE, exact E8 bytes, reader and helper extents, hashes, compiler sections
and every operand of the reader, sequence visitor and two formatters.
The signed-error column is the negative i64 branch.

| Reader | Example call site | visit_seq | Signed error | Expected | fmt | Private type |
|---|---|---|---|---|---|---|
| 0x25de660 | 0x1f2f9bf | 0x2d11940 | 0x2d11460 | 0x644f818 | 0x2d4a440 | NtlPriv |
| 0x25decf0 | 0x1ea874a | 0x2d11d20 | 0x2d11460 | 0x644f878 | 0x2d4a440 | NtlPriv |
| 0x25e0210 | 0x1f647f5 | 0x2d11630 | 0x2d11460 | 0x644f858 | 0x2d4a440 | NtlPriv |
| 0x25e08a0 | 0x1ea9d98 | 0x2d116f0 | 0x2d11460 | 0x644f838 | 0x2d4a440 | NtlPriv |
| 0x269d730 | 0x1ebfeda | 0x2b94050 | 0x2b93c30 | 0x644b9f8 | 0x2c7cd80 | SzPriv |
| 0x269de40 | 0x1e3e9d8 | 0x2b93c70 | 0x2b93c30 | 0x644b9d8 | 0x2c7cd80 | SzPriv |
| 0x26fd6c0 | 0x1d7ad61 | 0x25cdf70 | 0x25cdda0 | 0x6431d50 | 0x25eba20 | WeiPriv |
| 0x369cc10 | 0x3fe6139 | 0x41fbca0 | 0x41fbc60 | 0x6482cb8 | 0x4228e40 | WeiPriv |
| 0x46a6d80 | 0x402cb8b | 0x41fb610 | 0x41fb070 | 0x6482d38 | 0x4229540 | NtlPriv |
| 0x46a7390 | 0x410e70f | 0x41fb170 | 0x41fb070 | 0x6482cd8 | 0x4229540 | NtlPriv |
| 0x46a8200 | 0x408f7d9 | 0x41fd6d0 | 0x41fd690 | 0x6482bd8 | 0x4228fd0 | BigNtlPriv |
| 0x46a8910 | 0x3ff2e55 | 0x41fb550 | 0x41fb070 | 0x6482a98 | 0x4229540 | NtlPriv |
| 0x46a8f20 | 0x40125fe | 0x41fb0b0 | 0x41fb070 | 0x6482e78 | 0x4229540 | NtlPriv |
| 0x50bf0d0 | 0x5260281 | 0x4d61490 | 0x4d612c0 | 0x649a898 | 0x4d9c0a0 | NtlPriv |

* Reader displacements +752 and +1091 and visit_seq +152 select the
  same 32-byte object. The compiled references resolve to the same
  section too. The first three words are 0, 0, 1. The object has a
  single absolute relocation at +24. Its corresponding ELF RELATIVE
  addend chooses a complete 141-byte Expected::fmt. At +13 the method
  selects the empty suffix (1, 0), at +37 the exact u64 template.
  The 62-byte signed error handler at reader field +537 has its own
  matching type name in the template at +25.
* The bracket path reaches the 182-byte visitor via +297. It requests
  one u64, reports invalid length if absent, then requests IgnoredAny.
  The reader checks end_seq. The 33 switch entries for bytes 91 to 123
  agree after placing the compiler's PC32 entries relative to the table.
  Each lands on an instruction boundary. Only 91, 102, 110, 116 and
  123 leave the default block. No separate switch or literal credit.
* Five sets of three 24-byte serde_json Locations point to read.rs
  570:9 and de.rs 1434:17 and 1445:17. Each of the 29 distinct RELRO
  objects passes both the raw and RELATIVE comparison, 808 bytes
  including 232 slot bytes. In the [historical audit](../RE-002-node115-data-objects/)
  26 had zero compared bytes (736 including 208 slot bytes). D lines
  end in that prior byte count. This baseline predates overlapping
  evidence. Eight more GOT slots are followed through RELATIVE and
  the PLT through JUMP_SLOT to _Unwind_Resume. No data registration.

## Independent build and scope

[build.sh](build.sh) adapts the [vaults probe](../RE-010-i3925-vaults-ntl-json/)
to four unsigned visitors from [RE-004](../RE-004-node115-priv-qty-visitors/)
in the [struct harness](../RE-002-node115-elf-json-struct-readers/).
Its scratch lock uses the local serde_json 1.0.152 for the Location
lines, serde_core 1.0.229 and a remapped vendor path. The first build
keeps two io drop users, the second takes the drop address. These are
probe choices. Rust 1.95.0, LLVM 22.1.2, O3, overflow checks, 16 units,
ThinLTO. No executable is linked or run.

| Complete FDEs | Raw equal | Equal outside fields | Fields |
|---|---:|---:|---:|
| 9 × 1544 | 12552/13896 | 12456/12456 | 360 |
| 5 × 1550 | 6983/7750 | 6950/6950 | 200 |
| 14 total | 19535/21646 | 19406/19406 | 560 |

[records.json](records.json) indexes [unplaced bytes](body.bin) and
the four-byte PC32, PLT32 and GOTPCREL masks (112, 252 and 196).
All fourteen FDEs already have registry entries, seven from
[RE-001](../RE-001-node115-l1-quantity-json/) and seven copy entries
at the replay base. They are retained unchanged. The assets attribution
follows the private quantity visitor and derived Deserialize model. The code inlines serde_json. The wrapper
and original module names remain uncertain. Two instruction shapes
are reused across distinct addresses. No extra windows for callers,
methods or other helpers. No inventory denominator or gate change.

The earlier vaults packet matched four readers without registration.
[Staking](../RE-008-staking-wei-reader/) had a 1498-byte candidate
for 0x26fd6c0. This build gets the full 1544 with direct call to
0x25cdf70. Instruction comparison alone also accepts the Ntl model
at 0x46a8200. That identification fails on both templates, which name
BigNtlPriv. Other controls reject a shifted literal, altered word,
missing or shifted relocation, short extent and flipped opcode.

Of 83 distinct matched code addresses the unwind comparator reports
71 equal and 12 differing in CFA padding only (seven readers). Separate
helper failures in target/model bytes are peek_error 102/207 (three),
error 71/207 (three), parse_str 619/1069, and io drop 206/160 (four)
or 209/163 (one). The log lists all twelve. The allocator and unwind
runtime, transitive callees and final linker placements remain open.
For all twelve, the checker separately verifies the pinned placed
bodies from [reader errors](../RE-002-node115-json-reader-error-copies-link/),
[reserve](../RE-002-node115-serde-json-reserve-link/) and
[drop glue](../RE-002-node115-wave20-alloc-drop-link/) against the full
target FDEs. These other builds give exact bytes. Next test whether a
single build can reproduce both 0x5c56b60 via GOT 0x64e08f8 and
the fourteen reader windows.

## Replay

From repository root on Linux x86-64 with Python 3.12 and Capstone 5,
use two fresh paths. Both pairs reproduced identical records, bytes
and logs. The [checker](check.py) adapts the
[QuestionSpec comparator](../RE-002-i3929-elf-question-pair/).

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-quantity-tables
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/quantityA work/quantityB; do
    bash "$p/build.sh" "$d"
    bash "$p/family.sh" "${d}Family"
    python3 -B "$p/check.py" "$d" "${d}Family" >"$d.log"
    cmp "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
```
