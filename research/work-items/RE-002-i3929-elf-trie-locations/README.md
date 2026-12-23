# RE-002 #3929 · Linked alloy-trie locations and GOT destinations

RR04, foundation allocation, vendored-crates dependency. Static analysis
of Linux AMD64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99dbb52ccc plus the linked JSON and sysroot comparators.
All addresses are ELF virtual addresses with exclusive ends.

## Evidence

How many of the alloy-trie panic records survive in a linked binary,
and which indirect bindings do the paired users depend on? The
[object comparison](../RE-002-i3929-elf-retained-proof/locations.log)
already covered 187 records unpaired in the [historical audit](../RE-002-node115-data-objects/).
The linked comparison covers those same 208 LEAs plus 12 more. Only
the 199 nonoverlapping data windows enter the registry. No code,
GOT, tracing, literal or helper bytes are added to those totals.

| Path under alloy-trie/src | Locations | LEAs | Locations with paired callers |
|---|---:|---:|---:|
| hash_builder/mod.rs | 152 | 152 | 8 |
| mask.rs | 8 | 12 | 4 |
| nodes/branch.rs | 21 | 37 | 20 |
| nodes/leaf.rs | 1 | 1 | 0 |
| proof/retainer.rs | 14 | 14 | 8 |
| root.rs | 3 | 4 | 0 |

[check.py](check.py) scans .data.rel.ro at dynamic relocation slots
for 24-byte Rust Locations whose single RELATIVE addend names a .rs
path below the remapped directory. Length, line and column must be in
1..399, 1..99999 and 1..4999. Require the same bounds and panic class
in the audit. Compare each stored record, the pointed-to path and the
linked probe's matching R_X86_64_64. All 4,776 file bytes agree without
masks, including 1,592 zeros for pointers. Path prefix and target
addends are observed inputs. The 54 compiler records in [probe.bin](probe.bin)
are reused for repeated tuples. [records.json](records.json) gives
both VAs, all decoded load sites and each recorded relocation.

The optimized build accounts for 195 records including 0x63f3d98.
The other build retains root.rs 42:17 at 0x63f5270 and 0x6485798,
44:21 at 0x63f5288 and nodes/leaf.rs 139:9 at 0x64857b0. The first
two distinct root.rs coordinates occur in the same FDE at 0x1439bc0,
via 0x143a5f2 and 0x143a5de. The leaf reference at 0x4313d81 lies in
the 25,942-byte update at 0x430d990. This comparison cannot identify
the concrete type of each ordered root.

## Linked callers and bindings

Scan .text for candidate terminal disp32 references and require
seven-byte RIP-relative LEAs decoded from FDE starts. Other patterns
can be missed. Of 40 referencing FDEs, 24 match an optimized linked
caller across its complete extent, with a PC32 to the matching
Location at the corresponding offset. This covers 52 edges.
[offline.log](offline.log) F rows give hashes, bounds, FDE VA, frame
result, raw count, fields and symbol. Of 23,754 bytes, 22,111 agree
raw and 21,818/21,818 outside 484 four-byte fields (177 PC32, 56
PLT32, 251 GOTPCREL). Frames agree for 22 and differ by padding for
two. No deduction of full caller equivalence from those masks.

G rows give every GOTPCREL site by target FDE and field offset.
The same 27 slots serve all copies in the pairing. Both images have
zero slot bytes. Two GLOB_DAT entries name memcpy and memset. The
25 RELATIVEs lead to 17 functions and eight data addresses. H rows
compare complete function extents. Fourteen of 17 match outside
compiler fields, including TrieMask Debug via 0x64dfa10 to 0x1454020.
malloc (178 vs 194), sdallocx (152 vs 165) and tracing enablement
(409 vs 413) differ in size. The 0x1454780 helper is itself a caller.

Four .data callsites at 0x64efaa8, 0x64efac0, 0x64efa48 and 0x64efa60
have matching 24-byte storage and matching 120-byte metadata with a
backlink at +64. C rows give both addresses. The nested metadata
pointers beyond this cycle remain unchecked. The other bindings are
MAX_LEVEL storage, the previously compared slice masks and two
bytes 1.12.2 promotable tables. Each of the six paired branch and
extension callers references each table twice through 0x64df8c0 or
0x64df8c8. The 40-byte tables at 0x64040e8 and 0x64040c0 each have
five RELATIVE entries. B rows map those entries. Of nine distinct
methods, both clones and the shared is_unique at 0x161c5b0 agree
outside fields. Both drops have non-field differences. All four
to_vec and to_mut extents differ. These bindings are inferences from
the aligned callers and source symbols. They do not establish the
node's exact dependency versions or resolve deeper helper fields.

## Dependency control

[bytes.sh](bytes.sh) changes only the bytes package in the census
lock, from 1.12.2 to 1.11.1. The direct artifact names remain
unchanged, so build this after saving the two original images.
[bytes.log](bytes.log) records the second link. It retains the 24
aligned callers (22,103 raw bytes) and all 251 GOTPCREL uses.
This time all nine distinct promotable methods match, with equal
frames, 1,217/1,429 raw bytes and 1,189/1,189 outside 60 fields.
In particular the two to_mut extents grow from 185 and 181 to 316
and 312, as required at 0x161c820 and 0x161c670. The shared 22-byte
is_unique is raw-equal and counted once. No second data registration.
The same three direct helper extent differences persist. At 0x1689420
both builds expose an alias. The GOTPCREL relocation names usize
Display and the symbol lookup by address reports u64 Display at the
same probe address. Neither body alone identifies the source type.

## Allocator control

[alloc.sh](alloc.sh) adds the profiling and stats features to the
1.11.1 probe. In [allocator.log](allocator.log) 0x64df480 now points
to a matching 194-byte malloc at 0x6355830 (185 raw) and 0x64df4a0
to a matching 165-byte sdallocx at 0x635de30 (155 raw). Both frames
agree. A rows check the eight four-byte fields against the earlier
[jemalloc placement](../RE-002-node115-jemalloc-source-link/linked-comparison.json).
For each body two relaxed REX_GOTPCRELX references select the same
two BSS tables, the GOTTPOFF immediate changes to -4264 and a PLT32
selects the respective default function. The 2,632-byte TLS
initializer agrees. The default functions are outside this check.

The same 24 callers still agree outside fields (22,022 raw bytes),
as do the nine methods (1,223 raw bytes). Of the 17 GOT function
bindings only 0x64df760 to 0x5cffdc0 still has a different extent.
The build options are sufficient for this comparison. Their use
in the original executable remains an inference.

At 0x5cffdc0 the separate [tracing link](../RE-002-node115-tracing-log-link/)
already supplies all 413 target bytes. The checker compares that
linked interval and the TLS relaxation at +42 to the capture. The
current PIE has a GOTTPOFF field at +44, whereas the prior cdylib
object has TLSGD and PLT32 at +46 and +54. Both final signed offsets
select the same 48-byte CURRENT_STATE initializer, verified by hash
and an eight-byte shift control. The probe uses PT_TLS index 32 of
2,768 bytes (displacement -2,736). The target uses 160 of 4,480
(-4,320). This explains a code generation difference. The 409-byte
PIE body remains unequal, and the prior link receives no new credit.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5.0.7 and NumPy.
[build.sh](build.sh) uses the [census harness](../RE-002-i3929-alloy-trie-census/harness/)
and lock, alloy-trie 0.9.5, ThinLTO, overflow checks and retained
linker relocations. The second binary substitutes [probe.rs](probe.rs)
and uses opt-level 0. Neither binary is executed.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-trie-locations
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/trieA work/trieB; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "$d" >"$d.log"
    cmp "$p/offline.log" "$d.log"
    bash "$p/bytes.sh" "$d"
    python3 -B "$p/check.py" "$d" --bytes-1.11.1 >"$d.bytes"
    cmp "$p/bytes.log" "$d.bytes"
    bash "$p/alloc.sh" "$d"
    python3 -B "$p/check.py" "$d" --allocator >"$d.alloc"
    cmp "$p/allocator.log" "$d.alloc"
done
for f in base o0 older allocator; do cmp "work/trieA/$f" "work/trieB/$f"; done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

All four PIE hashes are checked on replay. Controls reject truncated
records, a shifted path, slot or addend, omitted relocation, damaged
pointer bytes and mutations to every scalar byte. Caller checks
reject truncation and a first-byte mutation. Registration uses
`check.py DIR --register` with the storage Location emitter, then
`make catalogue`. No gate change. Next check the remaining 16 caller
FDEs, starting with the pair of root.rs LEAs in 0x1439bc0.

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. All object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.
