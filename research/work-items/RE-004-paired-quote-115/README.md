# RE-004 #3908 · How does 0x3c4a9b0 combine two spot books?

Component assets. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b39d22e8cb. The mapped assets inventory identifies 0x3c4a9b0 as an
uncompared 613-byte extent. This packet compares the whole root, follows
the side reader to the conversion used by both levels and retains the
two mismatches. No gate, registration or additional twin credit.

## Reproduce

From repository root on Linux x86-64 with the cached locked dependencies,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e).
Only independently built tests execute. The locked risk manifest supplies
indexmap. The source reuses node115-base's L1Map and the relaxed-load
modelling choice from RE-006-node115-orderbook-fde-rebuild/bbo. Semantic
references are RE-011-i3918-precompile-routing/spot-paired-price and
spot-complement. No upstream build graph is inferred.

```sh
p=research/work-items/RE-004-paired-quote-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
target=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c4a9b0 --stop-address=0x3c4ac15 "$target"
objdump -d -Mintel --start-address=0x469f430 --stop-address=0x469f80f "$target"
objdump -d -Mintel --start-address=0x3c06980 --stop-address=0x3c06b46 "$target"
make verify catalogue-check
```

[Replay](replay.sh) uses edition 2024, opt-level 3, overflow checks and
16 codegen units. Two fresh builds must give the same [complete bytes,
FDEs, CIEs, references and comparison](census.json). [Offline output](offline.log)
records the input hashes, controls and tests.

## Observations

All addresses are linked ELF VAs. File offsets in .text equal VA minus
0x1000. The checker follows the actual .eh_frame ranges and the RELATIVE
slots. None of these three FDEs has an LSDA.

* At 0x3c11754 slot 0x64e9620 selects [0x3c4a9b0,0x3c4ac15). At
  0x3c1175a the caller tests tag 1. The root loads word zero of a
  32-byte row. The first map at +0x48 has 24-byte buckets. A miss
  returns error 3. The value at +16 selects a 160-byte bucket in the
  map at +0xd8. A miss there returns 4. Zero, singleton and hashed
  lookup paths are present in both maps.
* Calls at 0x3c4ab2c and 0x3c4ab46 pass flags 0 and 1 with member
  pointers 32 bytes apart. Both precede the first result test. The
  error byte at stack +9 has priority over +33. For successes the code
  at 0x3c4ab91..0x3c4abd8 selects unsigned maximum then minimum,
  skipping zero in either input. The key goes to output +8 and the
  prices to +16 and +24.
* [0x469f430,0x469f80f) reads the member's token at +24. The 344-byte
  token must have exactly one spot at vector +80. The selected
  288-byte book has maps at +168 and +200. The reader takes unsigned
  magnitudes of the first signed keys. For a different spot the calls
  at 0x469f757 and 0x469f789 use slot 0x64e4ee8 on present prices.
  The results change sides.
* That slot selects [0x3c06980,0x3c06b46). At 0x3c06a96 the first
  member differing from the input token wins. Two equal tokens give
  error 1. The selected token needs one spot or yields 0. Only then
  does 0x3c06ac6 compare against 100000000. Above gives error 8,
  equality gives 9 and below returns the spot and the difference.
  The second result word is zero on error.
* Bounds and unwrap GOT slots 0x64df620 and 0x64df830 resolve to
  0x1680cbf and 0x1680c10. Location pointers 0x6476678 and 0x64768d8
  reference l1/src/spot_meta.rs at 590:25 and 119:33. Location 0x6493b30
  references indexmap/src/map.rs at 762:26.

## Comparison and inference

[The Rust projection](paired.rs) treats the maps as token to outcome
and outcome to members, the levels as nonzero signed keys and the two
prices as optional nonzero words. Relaxed atomic loads retain row pointers
across the side call. A plain word caused argument promotion. The load
instruction alone does not establish atomicity. The complement originally
compiled to 453 bytes. Factoring peer selection into a fallible inline
lookup reproduces the shared error return and the full 454 bytes.

| Entry | Rust / target bytes | Raw equal | Residual outside relocations |
| --- | ---: | ---: | ---: |
| 0x3c4a9b0 | 613 / 613 | 543 | 28 / 565 |
| 0x469f430 | 927 / 991 | unequal extent | unaligned |
| 0x3c06980 | 454 / 454 | 418 | 0 / 414 |

For the two aligned bodies the checker places only object PC32, PLT32
and GOTPCREL fields of width four with addend -4, checking instruction,
symbol role and linked destination. All ten placements in the conversion
reproduce the target. It is a cross-range dependency only. Both CFI
programs agree after excluding the CIE pointer and initial PC, with
four extra zero padding bytes on the conversion object. The same build's
two hash symbols match 0x47172c0 outside one relocation each (367/371
raw). Token and outcome probes match 0x3ed2180 and 0x3ed2280 outside
eight fields each (212/244 raw). No nested placement claim for these.

After all twelve root placements the 24 differing instructions consist
of 19 R14/R15 exchanges, the two-instruction second tag check and three
permuted stores to disjoint words. The checker compares these instructions
separately without masking any of them. TEST bit zero with JE and CMP
one with JNE take the same success edge for tags 0 and 1. Invalid tag
3 distinguishes the two. This is a local diagnostic under valid Rust
layout assumptions. The root fails compiled identity.

The replay rejects 28 mutations including every displacement. Five
focused Rust tests cover layouts, both orientations, singleton and hashed
maps, tree and deque reads, sparse and empty books, duplicate members,
error precedence, complement boundaries and a second read that panics
even when the first side fails. Three existing map tests also run.

The side reader projection uses front and first_key_value. The target
materializes iterators with an out-of-line tree step. The helper's stack
and conversion-error paths still differ. Source Location records,
original types, caller closure, allocator, data and ELF identity remain
open. The root has no observed vtable dispatch. Next compare the iterator
build from RE-006 with this matched conversion in place of its external
boundary.
