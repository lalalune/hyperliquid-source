# RE-009 / #3910 · Checkpoint directory diagnostics in one Rust build

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether one checkpoint scanner can emit both exact-height
selection contexts, the set argument and its entry writer, and whether
the six registered diagnostic bodies can be placed with their bytes absent.

## Evidence

Change type is non-UI. The [set](../RE-009-i3910-storage-btreeset-debug-wave1/)
and [entry](../RE-009-node115-checkpoint-set-debug/) probes previously left
51 four-byte fields masked. The new Rust object and independent placement
agree at 2,298 of 2,298 code bytes, improving raw agreement by 192 bytes.
All six existing registrations are dependency code in the storage paths.
The three set callbacks retain `rust-alloc` and the writers retain
`rust-core`. There are no new windows or gate changes.

| Start | Role | Raw equal | Placed equal | Fields | Offset in placed.bin | FDE bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 0x23377f0 | Set | 170 | 181/181 | 3 | 0 | 40 |
| 0x25f8440 | Entries | 533 | 585/585 | 14 | 181 | 76 |
| 0x41c6d50 | Entries | 533 | 585/585 | 14 | 766 | 76 |
| 0x457dcf0 | Set | 169 | 181/181 | 3 | 1,351 | 40 |
| 0x50ede10 | Entries | 532 | 585/585 | 14 | 1,532 | 76 |
| 0x5431b10 | Set | 169 | 181/181 | 3 | 2,117 | 40 |
| Total | | 2,106 | 2,298/2,298 | 51 | | 348 |

[sections.json](sections.json) preserves the compiler output from build A,
including symbols, zero-field code, RELA records, CIEs, FDEs, exception
data, punctuation, the padding table and its three compiled methods.
[comparison.json](comparison.json) records every differing position,
binding, independent instruction witness and placement control.
[placed.bin](placed.bin) concatenates the computed bodies in table order.
[validation.log](validation.log) contains Linux build, fixture and replay results.

## Recovering the diagnostic call chain

[scan.rs](scan.rs) adapts the MIT [scanner](../RE-009-i3910-home-scan/).
The scan macro gives one outlined and one always-inlined use of the same
logic. The const parameter keeps the two completion probes distinct.
`CheckpointHome` uses the project's actual Display implementation. Calling
the marker for every shard without taking its address preserves a 403-byte
return path. [paths.rs](paths.rs) combines the
[sorted listing](../RE-009-node115-checkpoint-listing/) with the production
numeric path conversion. The synthetic test compares the scanner against
`DbHome::scan_checkpoints` and both selectors against each other. It covers
missing and empty directories, non-directory entries, malformed or overflowing
names, `007` and `+7` aliases, height zero, the u64 maximum, marker directories,
incorrect shards, global and EVM markers, and a rejected height.

[objects.py](objects.py) follows the emitted symbols from the selector to the
outlined scan and from both scan forms to a common set formatter. It resolves
the formatter's entry call and the writer's iterator and element references.
RIP-relative constants resolve through the other codegen units. The Rust
compiler inputs never include the captured executable or a target byte array.

[audit.py](audit.py) saves all six target ranges for scoring, erases them
before choosing any operands and repeats the derivation with another fill
byte. Zero and 0xcc give identical predictions and 69 disjoint instruction
witnesses. All addresses below are ELF virtual addresses.

* Four other 181-byte callbacks and four other 585-byte writers match their
  respective compiler templates outside RELA fields. All four in each group
  agree on each repeated data target. The five punctuation payloads match
  the compiler's bytes at those addresses. The 48-byte PadAdapter table at
  0x64078f8 has size 24 and alignment eight. Its three dynamic relocations
  reference full functions matching the emitted write_str, write_char and
  write_fmt sections outside their own relocation fields.
* The callback and a separate `Vec<String>` formatter come from different
  operands of the same scanner. The latter's vtable identifies a 20-byte
  quoted-element formatter. Its tail call resolves to 0x1689750. This
  distinguishes element types that share a masked set and writer shape.
* Each callback takes the uniquely closest of the three registered writer
  addresses. Each writer takes the closest of the three 534-byte iterator
  matches against the independent traversal probe. The nearest iterator
  by code also has the nearest navigate.rs:534:47 record to that scanner's
  map.rs:306:46 location. Both iterator panic paths use the scanner's same
  unwrap slot. The second iterator location is navigate.rs:161:36.
  The address ordering is a tested linker-layout inference. The registered
  candidate ranges and previous observations were known when choosing it.

| Scanner | Callback | Writer | Iterator | Quoted element |
| --- | --- | --- | --- | --- |
| 0x25d3f20 | 0x23377f0 | 0x25f8440 | 0x2389250 | 0x2d48220 |
| 0x4468e30 | 0x457dcf0 | 0x41c6d50 | 0x37c69d0 | 0x44dbc00 |
| 0x59ffa30 | 0x5431b10 | 0x50ede10 | 0x513d6b0 | 0x4f0d8d0 |

The comparator writes each signed 32-bit field as S + A − P. It decodes
the complete functions, checks each E8 and RIP-relative boundary and
compares all bytes with zero masks. The zR CIE and six FDEs agree in full
after placing their references. None has an LSDA. Unwind results already
reported by the [storage sweep](../RE-002-i11364-unwind-sweep-storage/)
remain prior evidence. Negative controls reject both end truncations, a
low-bit flip at every code and checked frame byte, 51 individual addend
shifts and 90 alternative assignments including the other writer copies.
The earlier borrowed-set and short-iterator mismatches remain negative.

## Separate caller comparison and limits

A second experiment restores the diagnostic helpers, then erases all five
caller ranges of [home-placement](../RE-009-i3910-home-placement/) before
repeating its binding rules. This Rust build emits three caller sections
for four of the existing placements. They give 9,286 raw equal bytes and
10,412/10,412 placed, with all 306 fields, 332 FDE bytes and 604 LSDA
bytes checked. The prune caller stays with the earlier probe. The two
experiments have different holdouts. The same compiler section is placed
at multiple observed copy addresses. This is a comparison of bounded
records, with no claim of a reconstructed whole link.

The build now emits the 61-byte home formatter, 403-byte marker, 203-byte
directory collector and 641-byte numeric path converter alongside both
diagnostic callbacks. These are comparisons against existing owners.
Of 18 additional direct helper forms at the outlined scanner, 15 match
outside their own fields. The file and directory predicates each compile
to 221 bytes against 291. The 938-byte dying_next still differs at 769
non-field bytes. The writer's own iterator is 502 bytes against 534.
The disjoint iterator witness therefore uses the earlier standalone
`traverse.rs` section. The static comparison cannot establish the original
flags, error paths outside these ranges or the behavior of a live node.

## Reproduce

Use Linux x86-64, Rust 1.95.0, an offline Cargo cache, Python 3.12,
pyelftools and Capstone. Run from the repository root. The first two
fresh builds used the source inputs at
`60ec7a248f7f44130c846f712942d8bd621179e3`, with unchanged files from
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. The updated DB manifest at
`0322ece6468d8e050a4cdd7c50ffac8d6f66ef17` added vendored shlex 1.3.0.
Cargo refused the older scan-errors lock under `--locked`. Running
`cargo +1.95.0 metadata --offline --format-version=1` on the staged
manifest resolved that one additional package. The build script now
copies this packet's [Cargo.lock](Cargo.lock). No shared manifest changed.
The initial two builds used the earlier scan-errors lock. A third fresh
build with this packet’s lock passed the same Rust fixtures, code comparisons,
FDE and exception comparisons and negative controls. The two original
section dumps were identical. The third build has different object symbols
and the same placed output. All six registry rows still held their earlier
masks at `e14519b8de6569dbfce0606865cb2008466fcf44`.

Only the rebuilt Rust program runs, in fresh synthetic directories. The release profile uses
ThinLTO, overflow checks and 24 caller codegen units. The LLVM inlining
threshold is 250, the import instruction limit 200 and the evolution
factor 0.3. Nearby settings in the log show different scanner and writer
boundaries. Compiler-generated symbol hashes and local frame references
can depend on the build path. The audit checks fresh code and field
layouts against the archived build and relocates the actual frames.

```sh
set -eu
p=research/work-items/RE-009-i3910-home-placement-context
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/audit.py" --registry
for tag in a b; do
    bash "$p/build.sh" "$tag"
    python3 -B "$p/audit.py" --registry --sections "work/checkpoint-context-$tag/sections.json"
done
```
