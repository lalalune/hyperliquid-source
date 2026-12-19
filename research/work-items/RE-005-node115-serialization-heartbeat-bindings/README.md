# RE-005 #3929 · Can one build explain both heartbeat weight readers?

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8601f56194. Static comparison, no registration or gate change.

## Observations

[Heartbeat snapshot](../RE-005-node115-serialization-heartbeat-snapshot/)
used separate builds for the snapshot and its two-option prefix. The
default parent had 855 bytes. A reduced import limit recovered 856 but
left 32 reordered bytes in the same-crate prefix. [Greeting maps](../RE-005-node115-serialization-greeting-maps/)
separately reproduced the group. This build gets both readers, the group
and two map consumers together. The unlinked code still has **three
inconsistent symbol placements**.

All ranges are half-open ELF VAs. Each indexed start is checked against
its decoded FDE. Offsets in the table are decimal operand positions.

| Caller | Operand | Destination in #115 |
| --- | ---: | --- |
| 0x232b210, instruction at 0x232b276 | +103 | 0x2702800..0x2702b58 snapshot |
| snapshot | +24 | 0x2cf04a0..0x2cf0785 prefix |
| prefix | +161 | 0x2707930..0x2707a91 group |
| group | +22 | 0x2dd27c0..0x2dd297d group weights |
| snapshot and group weights | +180 and +16 | 0x29356c0..0x29357a4 address and weight |
| address and weight | +20 | 0x2cd7d20..0x2cd7d86 address bytes |
| snapshot | +266 | 0x2db0090..0x2db01b1 trailing weights constructor |
| group weights and trailing constructor | +107 and +47 | 0x2318720..0x2318858 dedup |

The two compiled dedup symbols have identical 312-byte code and linked
CFA programs. Their destination is counted once. Conversely each row
below has a single compiled symbol and two target starts. For both
possible placements [join.py](join.py) computes S - P - 4 at every
call. Neither choice works. The failed sites are in [records.json](records.json).

| Compiled symbol role | First target and callers | Second target and callers |
| --- | --- | --- |
| Optional group cleanup | 0x2784440 from snapshot +645 and prefix drop 0x2781da0 +15 | 0x2e064e0 from prefix +705 and +723 |
| Row vector reader | 0x232cb60 from snapshot +191 | 0x232d520 from group weights +26 |
| Tree collection | 0x239f350 from group weights +170 | 0x23a87b0 from trailing constructor +105 |

The compiled cleanup calls all use STT_SECTION relocations to section
11 in the same object. Both vector calls use section 28 there. Both
tree calls reference the same undefined symbol with one definition
in section 14 of another object. The checker verifies each original
ELF symbol index and addend before testing the placements.

Both cleanup copies match the same object, six destinations and frame.
That explains the [name prediction failure](../RE-005-node115-serialization-relocation-fields/)
at 0x2cf04a0. Assigning either address globally breaks two other calls.
The vector and tree bodies have different extents from this build.
They are excluded from the matched set.

## Implementation and comparison

The probe reuses the MIT snapshot, map, scalar, allocator shim and pair
sources. It extracts the option helpers to their own rlib and adds a
separate retained weight reader that can inline collection. The original
snapshot consumer keeps collection out of line. The names and source
organization are hypotheses. The option bounds in the compiled literal
at 0x451270 are zero and one inclusive. The two alternative error names
at 0x5eb108 and 0x5eb150 agree byte for byte. On vector failure the
prefix is dropped. The constructor sorts and deduplicates before the
64/65 distinct-key deque/tree split. These are static interpretations.

Both weight consumers reference the same callback. The probe uses the
two nested address wrappers from [the pair probe](../RE-005-node115-serialization-addr20-u64-decode/harness/pair.rs)
and unwraps the address into the returned tuple. This recovers the 228-byte
callback and the raw-equal 102-byte array decoder it calls. The second
operand at +75 points to the scalar reader at 0x2cd7ac0.

The 18 measured FDEs include the B-tree iterator and drops at 0x2447f90,
0x246e3a0 and 0x2474d20, deque shrink 0x24ce380 and guard 0x2488570,
and insertion sort 0x26c6ef0. The checker compares two navigate.rs
Location records, including the path, RELATIVE addends and line/column
bytes. It checks dynamic names for memcpy, memmove and memcmp. See the
record for every raw object, range, hash, field and unwind program.

[Offline log](offline.log) gives 6,310/6,669 equal bytes unplaced,
6,297/6,297 outside 93 four-byte PC32, PLT32 or GOTPCREL fields with
addend -4, 646 CFA bytes and 307 LSDA bytes. Two raw matches and 16
relocation-qualified matches, 17 distinct object hashes, zero additional
credit. The 18 extents are a selected comparison set. The record also
retains six unequal extents across four compiled symbols.

## The two tree constructors

[trees.py](trees.py) tests the two 384-byte targets separately from
the joint reader build. Two rlibs each collect the same 32-byte rows
into a BTreeMap. The crate tags designate the two callers for this
experiment. Swapping those tags alone cannot be distinguished by the
fixed bytes. The displacement at +331 selects a different sort slot.
Both constructor callers are checked again in the ELF.

| Edge | Group weights | Trailing weights |
| --- | --- | --- |
| Constructor | 0x239f350 | 0x23a87b0 |
| Long sort slot | 0x64e5180 | 0x64e5468 |
| driftsort_main | 0x4f45180 | 0x4f39af0 |
| drift sort | 0x4f673a0 | 0x4faa980 |
| Quicksort slot | 0x64eb690 | 0x64eb7f8 |
| Quicksort | 0x4e9a0e0 | 0x4eacf10 |

At +23, +185 and +291 the two constructors converge on the same
vector collector 0x22c1710, bulk builder 0x1cf3e00 and insertion sort
0x26c6ef0. The collector calls reserve 0x231e050. Eight units per
rlib recover these four and the two paths through drift sort. The
quicksort sections are 1,524 bytes versus 1,508 in the target. Four
units reproduce both drift sort sections unchanged and match both
quicksorts, including their edges back to drift sort. They share
0x4e62730 (recursive median of three) and 0x53f6c70 (small sort with
scratch). Three same-section calls to 0x4e62730 at +58, +80 and +106
are checked without masking. The allocator growth call at 0x231dc90
still differs in extent, 156 versus 233 bytes.

[Tree records](trees.json) preserve both sets of relocation lists
for the shared bodies, the eight-unit failures and the 13 literal
and Location checks. [The tree log](trees.log) covers 14 distinct
FDEs, 12,228/12,762 raw bytes, all 12,214 fixed bytes, 137 fields,
782 CFA and 181 LSDA bytes. Controls corrupt every byte singly,
truncate each section, change unwind records and swap the four
pairs of relocation lists. Each swap fails even though the pair
has the same unplaced code. Together with the reader build, counting
0x26c6ef0 once, this gives 31 addresses, 26 object hashes, 18,285/19,174
raw and 18,258/18,258 fixed bytes across 229 fields. This union is
a comparison across builds. It does not resolve any of the three
placement contradictions in the first build.

## Reproduce

Run at repository root with Python 3.12, Capstone 5, pyelftools 0.33,
rustc +1.95.0 (59807616e), edition 2021 except the edition 2024 shim,
v0 symbols, opt-level 3, checked overflow and five node codegen units.
Direct PIE object emission with the default import limit. No Cargo
resolution or execution of any compiled object or captured program.
The separate tree probe uses the same compiler and optimization level,
ThinLTO with saved objects, two rlibs at eight and then four units each,
a 16-unit consumer and the single-unit edition 2024 allocator shim.

~~~sh
p=research/work-items/RE-005-node115-serialization-heartbeat-bindings
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/join.py" >work/heartbeat-bindings.log
cmp "$p/offline.log" work/heartbeat-bindings.log
python3 -B "$p/trees.py" >work/heartbeat-trees.log
cmp "$p/trees.log" work/heartbeat-trees.log
python3 -B -m unittest tests.test_serialization_heartbeat_snapshot_115 tests.test_serialization_greeting_maps_115 tests.test_serialization_paired_maps_115
~~~

Initial capture used --write. Two builds must reproduce the same records.
Eight units change the 856/353-byte snapshot and group to 855/351.
Controls reject truncation and extension at every extent, 408 edits
at body ends and all operand bytes, and six frame corruptions.

## Limits

No global link, original CGU partition, runtime behavior or whole
component identity is inferred. The scalar reader 0x2cd7ac0 and set reader
0x232b4e0 also miss, at 224/229 and 564/885 bytes. Allocator, panic,
sort and unwind runtime calls remain external. No vtable is identified
on the compared paths. Next test separate row types for both vector
and tree calls and check whether both copies survive optimization.
