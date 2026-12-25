# RE-004 #3908 · Which pair does a spot number select at 0x46aa570?

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 2fb4473e1a. One complete target FDE, one unequal Rust
STT_FUNC, zero qualified matches. No identity or denominator change.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 (59807616e), Cargo and GNU objdump, run

```sh
p=research/work-items/RE-004-spot-pair-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x46aa570 --stop-address=0x46aa760 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x46ec470 --stop-address=0x46ec630 artifacts/node/115/hl-node
make verify catalogue-check
```

The replay builds vendored indexmap 2.7.1 through the existing locked
`src/node115-risk-spot-hold-reserve` manifest. Its rlib supplies the map
dependency only. The RE-010 admission harness's older dependency set
required an uncached hashbrown 0.14.5. No target dependency version is
inferred from this choice. Two rustc object builds use 16 codegen units,
optimization level 3 and overflow checks. The checker reads each object
independently. Only tests of the new Rust execute. The new projection
reuses the RE-004 batch 19 error envelope and the RE-010 spot classifier.
See [stdout](offline.log), [complete object function](bodies.bin) and
[raw target bytes, frames, references and branch records](census.json).

## Observations

Addresses are linked ELF VAs. The .text FDE covers [0x46aa570,0x46aa753),
file offset 0x46a9570. Thirteen INT3 bytes lead to the next entry. Calls at
0x2c6fa52 and 0x2c6fe02 test AL bit zero before consuming RDX, as in
RE-001-node115-numeric-selector. These are selected callers.

* Below 100000000 the bound at RSI+0x10 guards a 32-byte row load from
  [RSI+8]. The first word and RSI+0x48 go to slot 0x64e4ec8, resolved by
  R_X86_64_RELATIVE to the registered token classifier 0x3c07600. Only a
  zero byte admits the original index. The RE-010 classifier rejects
  fixed tokens and tokens mapped to an index, including a missing record.
* Otherwise subtract 100000000 and divide by ten. Remainders 2 through 9
  go to 0x46aa71a. Remainders 0 and 1 select offsets 0 and 32. The quotient
  undergoes two lookups. The singleton checks at 0x46aa61c and 0x46aa630
  compare bucket +0x98. For longer tables, two calls each to 0x47172c0
  and 0x3ed2280 correspond to IndexMap hash and get_index_of. The first
  miss stores tag 0xfc and calls 0x46ec470. Its upper branch subtracts
  0xf0 and uses slot 12 of the signed table at 0x7d887c. Adding 0x3f13dae
  reaches 0x46ec62a, a pop/return sequence with no payload access.
* The second lookup bounds failure reaches 0x46aa73d. Slot 0x64df620
  resolves to 0x1680cbf with Location 0x6493b30, indexmap/src/map.rs
  line 762 column 26. Bucket stride is 160. At 0x46aa6d3 the word at
  bucket +0x18 or +0x38 indexes the token vector at RSI+0x18. An invalid
  token reaches 0x46aa730 and slot 0x64df830, resolving to 0x1680c10
  with Location 0x64768d8, l1/src/spot_meta.rs line 119 column 33.
* Token stride is 344. Only a length of one at +0x60 permits dereferencing
  the pointer at +0x58. The value returned in RDX has no further range
  check here. No meaning is assigned to RDX on absence.

## Comparison and inference

The inferred types are Option of a machine word, side records, two maps,
and an error dropped on failed validation. Unknown fields are opaque.
The object and target each decode fully. Outside the singleton paths the
checker pairs target instruction ordinals 0–86 and 97–115 with source
0–86 and 95–113. It checks 81 exact instructions, 15 branch mnemonics
and destinations, and ten reference instructions against object relocations
and linked destinations. Each branch record gives target ordinal, destination
ordinal, target size and source size. Three short branches become long
at ordinals 49, 62 and 75, adding 3, 4 and 4 bytes respectively.

The remaining 7 bytes of the 483 versus 465 difference occur at target
+0x172..+0x199 and object +0x167..+0x187 (exclusive ends). Both multiply
the token index by 344. The object compares the length in memory and
branches directly to the zero return on inequality. Equality loads the
pair and sets EAX to one. The target keeps the length in RCX, skips only
the pair load on inequality, then zeroes EAX, compares again and jumps
to the shared SETE at +0x4b. Thus for every valid length both read the
same pair only at one and return the same flag. An earlier first-then-filter
probe read the first entry for longer vectors and was discarded.

Both FDEs are 72 bytes with no target LSDA. After the PC, CIE reference
and range, their CFI programs differ only in the advance to the epilogue
(0x1a6 versus 0x194). This diagnostic correspondence supplies no aligned
byte metric or shared mask. The registry records an extent mismatch.
Four Rust tests cover both classes of rejection, map sizes zero, one and
many, both sides, unsupported digits, an invalid token, lengths zero,
one and two and the maximum word. Seven object mutations must fail,
including changes to the singleton guard and reference fields.

## Following calls from the same build

For each Rust root relocation naming a classifier, hash or probe,
the replay looks up the actual symbol in the build's codegen units.
It recurses through direct calls from those helpers. Each distinct
target below has both full extents in the support records. These are
dependency checks only. No additional windows or twin credit are claimed.

| Target VA | Role | Raw equal bytes | Four-byte relocation fields |
| --- | --- | ---: | ---: |
| 0x3c07600 | token classifier | 388 / 416 | 8 |
| 0x47172c0 | word hash, both maps | 367 / 371 | 1 |
| 0x45927a0 | byte writer | 471 / 471 | 0 |
| 0x3ed2180 | token map probe | 212 / 244 | 8 |
| 0x3ed2280 | outcome map probe | 212 / 244 | 8 |

The initial hash measured 355 bytes with an out-of-line usize Hash call.
The target stores the key at stack +8, sets EDX to 8 and calls 0x45927a0
at 0x471733b. Instantiating a second key width in the build keeps the
shared byte writer generic over length. The resulting two word-hash
symbols have identical bodies and relocations and share one target.
Only actual PC32, PLT32 and GOTPCREL fields with addend -4 are excluded
in these helper comparisons. All remaining bytes agree. Nested panic
slots and Location destinations are recorded but not fully placed.

## Limitations

The check assumes valid Rust collections and matching helper contracts.
It leaves the other error cases, allocator behavior, exact source
Location data, unwind linkage, original map types, data/vtable identity
and whole-ELF equivalence open. No vtable call occurs in
the selected root. Next, reproduce the shared flag materialization while
preserving the guarded read, then recheck all ten operands.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:119:33` in 0x46aa570 (token lookup
unwrap); the harness had the unwrap in `projection.rs`. The lookup is now `SpotMeta::token` in
`l1/src/spot_meta.rs` (a `[path]` module, unwrap on line 119, column 33) and `replay.sh` passes
`--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does. `bodies.bin` is
byte-identical; `census.json` changed in one anonymous rodata symbol index only. The window is
still an unmatched same-extent candidate (465 vs 483 B), as before. After the change
`tools/panic_locations_115.py` reports 1 first-party Location, 0 without harness code.
