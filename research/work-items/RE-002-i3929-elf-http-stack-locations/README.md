# RE-002 #3929 · Location loads and tracing callsites in the linked HTTP stack

RR04 ELF integration. Foundation allocation, vendored-crates dependency.
Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f797e81e53. Static comparison only. Addresses are ELF VAs,
with exclusive ends. No gate request.

## Evidence

Which panic records and mutable statics can linked probes reproduce
together with the code that references them? The earlier
[object comparison](../RE-002-i3929-elf-http-locations/) included unlinked
and unoptimized objects. The optimized build provides all caller and GOT comparisons. A second
linked build supplies the data and xrefs missing at opt-level 3. The sets
overlap and their byte counts must not be added.

| Dependency | Candidate Locations | Opt 3 | Additional opt 0 | With paired caller | Zero compared bytes in the old partition |
|---|---:|---:|---:|---:|---:|
| h2 0.3.26 | 874 | 873 | 1 | 505 | 368 |
| bytes 1.11.1 | 204 | 160 | 44 | 97 | 107 |
| http 0.2.12 | 342 | 337 | 5 | 239 | 103 |
| hyper 0.14.29 | 192 | 191 | 1 | 70 | 122 |
| tokio 1.53.1 | 399 | 339 | 60 | 172 | 221 |
| Total | 2,011 | 1,900 | 111 | 1,083 | 921 |

[records.json](records.json) gives all registered extents, coordinate
tuples, source offsets, dynamic addends, decoded LEAs and paired edges.
[probe.bin](probe.bin) packs 1,140 linked 24-byte source records covering
1,048 distinct coordinates. Some callers choose different copies.
The 48,264 target file bytes all agree, including 16,088 zero slot bytes.
Only these Locations are registered. The last column uses the
[historical snapshot](../RE-002-node115-data-objects/) and includes
records since explained by other work.

Select eight-byte aligned .data.rel.ro slots with one RELATIVE relocation,
zero stored pointer, u64 length 1–399, u32 line 1–99999, u32 column
1–4999 and a .rs path under the five remapped z_vendor source directories.
Require a matching path at both dynamic addends, a resolving static
absolute relocation on the source side and a decoded load in both images.
The prefixes and target addends are observed. Scan signed displacements
in .text and decode seven-byte RIP-relative LEAs from FDE starts. Other
load forms are outside the denominator.

The [supplement](supplement.sh) adds the two already locked direct
dependencies bytes and http to the harness and uses the earlier
[auxiliary functions](../RE-002-i3929-elf-http-locations/aux.rs).
At opt-level 0 with LTO off, the 111 misses have 47 distinct coordinates.
For h2 hpack/table.rs 226:43, 0x17afc74 loads 0x641c910 and probe
0x49a4b9 loads 0x8fad78. For hyper proto/h2/server.rs 472:33,
0x2b72884 loads 0x6448c78 and probe 0x278355 loads 0x8e3ce8.
The opt_level field selects the image for source addresses in each row.
These are data matches with independent loads. No paired caller claim
for the additional 111.

## Implementation and comparison

The [offline log](offline.log) reports 5,967 loads across 1,985 FDEs.
A paired caller has equal extent, corresponding LEA offsets and identical
code outside the four-byte fields of the linked source relocations.
Reject a pair if *any* PC32 field reaches a selected dependency's Location
in only one image or reaches different coordinates. This excludes eleven
pairs, including 0x14f5600 at field +539. Select the lowest passing
source VA per target. The 752 selected bodies have 463,156/517,789
raw-equal bytes. All require normalization. Their unwind comparisons
give 746 equal and six differing by CFA padding. They pair 1,991 LEAs.
Another 1,233 caller extents remain unpaired.

F lines give source, target, target end, FDE, unwind result, raw count,
both hashes, decimal offset/type masks and source name. Of 15,086 fields,
6,488 are GOTPCREL, 2,754 PLT32, 5,580 PC32, 52 GOTTPOFF and 212 TPOFF32.
The PC32 fields include 2,679 RELRO and 689 writable data references.
Direct code, .rodata, PLT and TLS placements are not proved here.
No code registration.

G and import lines follow the 6,488 GOT references to 279 target slots
in 280 bindings. All have equal zero storage. Fourteen imports agree
by name. Relative destinations comprise 186 code bindings, 75 .data,
four RELRO and one BSS. H lines compare 182 distinct function pairs
against 181 target starts. 165 agree outside source relocation fields,
14 have different extents and three differ despite equal extent. 53
target starts also occur among the callers. In particular two probe
slots converge on 0x64e0d10 → 0x5c75b60. The 18-byte core panic fails
against 32 bytes. The 32-byte std begin_panic matches 29 bytes raw and
the remainder is its GOT field at +28. Instruction agreement alone can
hide a different callee. All twelve conflicting references pass the
same eleven bytes "invalid key" and matching Location coordinates.
At 0x1522f40 the literal is 0x4692af and the Location is 0x6400470.
The other four references have distinct messages. The target's nested
call uses 0x64ec5c8 → 0x5c78360 → 0x5c80340. These 9-byte and 44-byte
bodies match the std probe outside the logged fields. This supports
the begin_panic attribution for all sixteen target references, while
the twelve core panic bindings remain mismatches.

With the [slab 0.4.9 lock delta](slab.patch), all sixteen sites in
the optimized build select a single GOT word 0x2f5218 → 0x237640,
whose 32-byte begin_panic matches the target outside its GOT field.
The sixteen caller comparisons give 25,987/28,487 raw bytes, with
identical coordinates and messages. The alt lines retain every mask.
These are alternate comparisons of the same target extents.
In the twelve previously conflicting cases, the h2 Location is
proto/streams/buffer.rs 48:25 or 65:25. Both operations index a slab.
With default features, slab 0.4.9 uses the std prelude whereas 0.4.12
declares no_std unconditionally. Both spell the index failure as
panic!("invalid key") in src/lib.rs. The different panic expansions
explain the GOT discrepancy. This supports the older build as a
candidate without uniquely dating the node's slab dependency.

## Writable data and back-pointers

D lines record every direct .data operand. The caller pairs select
167 distinct tracing callsites directly and 74 more through the GOT,
200 h2 and 41 hyper in total. Each 24-byte callsite has interest 0xff
at +16 and points to a 120-byte RELRO metadata object whose +64 points
back. Both records, relocation sets, four strings, ordered field names
and 48-byte vtable storage agree in all 241 comparisons. For example
0x64f1e70 → 0x641beb8 → 0x64f1e70 names headers.rs line 891, with
table 0x641b640. This supplies linked caller evidence for a subset of
the [metadata study](../RE-002-i3929-elf-tracing-metadata/).

There are 25 vtable pairs across 21 target tables. The 24-byte
set_interest and four-byte metadata methods agree raw. The 14-byte
private_type_id agrees except for PC32 at +6. The referenced 16 bytes
at target 0x453670 differ from the probe at 0x824d0 in every case.
The remaining writable objects agree over their complete source symbol
sizes. Tokio's counter 0x64fee18 is four bytes, signal globals 0x64fee20
span 32 bytes, and tracing MAX_LEVEL at 0x64fee60 spans eight bytes.
These corroborate the [Tokio study](../RE-002-node115-tokio-enter-guard-link/).
No additional credit for these objects or the tracing cycles.

## Reproduce

Use the [locked harness](../RE-002-i3929-h2-tracing-log-census/harness/)
with cached dependencies, rustc and Cargo 1.95.0, opt-level 3, ThinLTO,
overflow checks, Python 3.12.3, NumPy 2.3.5 and Capstone 5.0.7. The build
retains static link relocations. Neither executable runs.

```sh
p=research/work-items/RE-002-i3929-elf-http-stack-locations
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/http-a work/http-b; do
  bash "$p/build.sh" "$d"
  bash "$p/slab.sh" "$d"
  bash "$p/supplement.sh" "$d-low"
  python3 -B "$p/check.py" "$d" "$d-low" >"$d/replay"
  cmp "$p/offline.log" "$d/replay"
done
cmp work/http-{a,b}/base
cmp work/http-{a,b}/old
cmp work/http-{a,b}-low/base
```

Two independent builds and replays agree. Use --register to regenerate
the packed data and shard with the repository Location emitter.
Controls reject truncated code and records, nonfield instruction changes,
missing, shifted or mistargeted slots, shifted paths and individual
nonpointer byte changes. The log retains all 111 optimized misses.
Next compare the unresolved equal-length GOT helpers, including
0x5bb4670, across allocator feature sets. Production flags, complete
dependency identity and whole-ELF equivalence remain unresolved.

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

## Withdrawn windows on 2026-12-23

3 of the objects verified here had meanwhile been registered by other
packets on main. `withdrawn.json` lists each address with the window id
that covers it. The checker still compares all objects, but registers
only the others, so the counts above and in the log are comparison
counts and the registry shard is 3 windows smaller.
