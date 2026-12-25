# RE-001 #3906 · How far does the signed-size build reproduce the JSON reader?

Foundation, static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF VAs with exclusive ends. Source base 4ccbfac4d6 plus [the size
probe](SIZE.md). No execution of either the captured node or a probe.
These are comparisons within one build. No new windows or gate changes.

## Observations

[0x3753020,0x375328c) calls 0x4217720 at 0x3753156. This reader
calls peek_error at displacement field +143 and error at +1292.
The indirect call at field +397 selects 0x64e08f8, whose RELATIVE
record points at StrRead::parse_str. The earlier build reproduced
the caller and signed reader but missed all three helpers.

| Complete FDE | Original bytes emitted | Change memchr | Also retain parse_str_raw | Raw equal in last build |
| --- | ---: | ---: | ---: | ---: |
| 0x3ef1a90–0x3ef1af6 | 207 | 102 | 102 | 75/102 |
| 0x3ef3450–0x3ef3497 | 207 | 71 | 71 | 52/71 |
| 0x5c56b60–0x5c56dcb | 1,069 | 1,069 | 619 | 573/619 |

All three columns use a usize key and the same signed reader.
[original-memchr.log](original-memchr.log) uses 2.8.3. [no-raw.log](no-raw.log)
uses the vendored 2.8.2 suggested by the [position
comparison](../RE-002-node115-json-read-positions-link/). The constructors
now call position_of_index at 0x5c56920. The peek path also references
read.rs 580:59 at 0x64c24e0. The [final build](readers.log) keeps the
address of StrRead::parse_str_raw. The UTF-8 reader now calls
parse_escape at 0x5c55f50, skip_to_escape at 0x5c567c0 and reserve at
0x5c57df0. This separates a shared escape parser from the earlier
inlined switch. Version and reachability are sufficient probe choices.
The original build graph is unknown.

Both position dispatchers have identical unplaced bytes. At +29 the
position helper selects GOT 0x64eb010, storage 0x64fdc08 and the
memrchr detector 0x47562d0. At +95 it selects 0x64eb018, 0x64fdc00
and the count detector 0x4756570. Their SSE2 and AVX2 choices resolve
to 0x4756370 and 0x4756330 versus 0x47569d0 and 0x47565d0.
All six FDEs qualify. Exchanging the detectors preserves instruction
shape but fails the check against their storage and SSE2 targets.
Only initial bindings are measured. Runtime choice remains unknown.

## Key inference and limits

The caller's field +151 selects 0x3f4ca70. The new MapKey object
still has 175 bytes against 184. Both have a call field at +55.
Following the compiled field reaches a 389-byte usize number reader
that qualifies against 0x3ef3110. The same body also fits 0x3ef2dc0
from the alternate key parser at 0x3f4c9b0. As in the [time
packet](../RE-001-node115-foundation-json-time/), only the former has
tables 0x646d730 and 0x647b270 selecting the formatter at 0x38db760
and the literal usize at 0x94518f. The alternate selects u64. The
earlier u64 key modeled width. The public key type remains unknown.

Fields +284 and +370 of 0x3ef3110 select invalid_type and invalid_value.
Both 94-byte objects qualify against either destination. Their +75
fields instead identify distinct templates at 0x44f07a and 0x446a6b.
The following depth is incomplete. In particular the two constructors'
ErrorCode cleanup emits 242 bytes against 44 at 0x3f3c090. Inspect
its transfer to 0x3f38b20 next. The JsonUnexpected formatter at
0x5c55110 remains outside the measured set. Full placement,
personality, allocator and integrated identity remain open.

## Comparison and controls

Two fresh ThinLTO builds give identical logs. Of 47 qualifying FDE
placements (45 distinct object hashes), one is raw equal and 46
qualify outside object relocations. Total 12,820/13,972 raw and
12,696/12,696 outside 82 PC32, 99 PLT32 and 138 GOTPCREL four-byte
fields, all addend −4. Every F row records bounds, FDE, normalized
frame comparison, object and target hashes, raw count and mask
offsets. The two mismatched extents above are excluded. No whole
component denominator. Earlier registered helpers receive no extra
credit. Normalized frames agree for all 47 via unwind_compare_115.py.
The data comparison covers 13 Locations and three vtables.
Each removed field breaks equality. A flipped displacement passes
the code mask while changing the operand. First-byte mutation,
truncation, incorrect data addends and missing data relocations fail.
The observed reference addresses are read from the target.

## Reproduce

From the repository root after the two [size builds](SIZE.md), use
fresh output paths. Same Linux Python and Rust dependencies as that
recipe. Rust 1.95.0, O3, 16 consumer CGUs, overflow checks, v0 names,
disabled linker. All vendor changes are selections in a copied manifest
and lockfile. Each lock is checked by SHA-256.

~~~bash
set -eu
p=research/work-items/RE-001-node115-foundation-map-price
for i in A B; do
    bash "$p/build-readers.sh" "work/mapSize$i" "work/readers$i"
    python3 -B "$p/check.py" "work/readers$i" --compare readers >"work/readers$i.log"
    cmp "$p/readers.log" "work/readers$i.log"
done
for mode in original-memchr no-raw; do
    bash "$p/build-readers.sh" work/mapSizeA "work/readers-$mode" "$mode"
    python3 -B "$p/check.py" "work/readers-$mode" --compare "$mode" >"work/readers-$mode.log"
    cmp "$p/$mode.log" "work/readers-$mode.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
