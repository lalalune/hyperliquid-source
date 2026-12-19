# RE-001 #3906 · Which key does 0x4555d80 search?

Foundation allocation, rust-alloc dependency. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `06fa77ca05e787ef6027d29ac5df0153cafaa83d`. Static only.
The [vote search](../RE-010-i3919-exchange-vote-search/) identified
0x4555d80 as an uncounted sibling. Here its own caller and comparator
constrain a different row layout. All addresses are ELF virtual addresses.

## Evidence

* 0x3691520–0x36920b4 copies 176 bytes at 0x36918d9–0x36918f2. At
  0x3691900 it passes the copy's address in RDX to 0x3cc87b0–0x3cc8aea.
  The occupied result uses a 128-byte stride in the tree at 0x369192c
  and a 304-byte stride plus 176 in the ring at 0x3691b6e–0x3691b80.
  The preceding bounds check has a [base entry Location](../RE-001-node115-loc-edge-3691fd5/).
* The entry saves that key in R14. The ring arm moves it to RSI
  for the call at 0x3cc87e5. The tree arm copies 176 bytes at
  0x3cc8924–0x3cc8932. Calls at 0x3cc8947 and 0x3cc8973 reach
  0x35bfc20, which scales a leaf index by 176 and starts the key array
  at +0x580 (11 × 128). Both copies use the memcpy GLOB_DAT slot.
* The direct E8/E9 scan found only that ring caller. Capstone decodes
  from each FDE start to check instruction boundaries. Indirect callers
  are unresolved. The five search comparisons pass query first in RDI
  and stored key second in RSI. At 0x452b0a0+0x11 the comparator reads
  the stored word. It maps unsigned words below 2^63+13 to rank 5 and
  subtracts 2^63+13 otherwise. It returns the ordering of stored rank
  against query rank for unequal ranks via +0xab.
* Jump table 0x7d3764 entries 3 and 4 both lead to 0x452b0fe.
  For these equal ranks the code compares the common prefix using
  memcmp on pointers at +16, then lengths at +24, then subtracts
  the query byte at +32 from the stored byte. The Vec and Boolean
  types in [search.rs](search.rs) model valid byte buffers and flags
  0 or 1. Other equal ranks are unsupported and fail explicitly.
  Neither field names nor this restriction are attributed to the node.

## Implementation and comparison

One new complete .text FDE, 0x4555d80–0x4555f31. Zero raw-equal
bodies, one relocation-qualified, zero unresolved in this denominator.
[bodies.bin](bodies.bin) is the unmodified 433-byte STT_FUNC.
413 bytes match directly. All 413 non-field bytes match. PLT32
fields at offsets 67, 202, 238, 347 and 384 have addend -4 and must
resolve to 0x452b0a0. Placement gives 433/433. The placed CIE and
FDE agree and there is no LSDA or vtable dispatch in this search.
No first-party or gate credit. No new credit for the other two
same-shape searches at 0x24c7fa0 and 0x57fa7e0. Their five calls
each go to different comparators.

Two clean rustc 1.95.0 sysroot builds agree. Changing the split to
240 + 64 preserves the search bytes, so only the caller and tree
evidence distinguish the layout. Reversing arguments changes 19
non-field bytes. Adding eight bytes to the value changes six.
The checker also rejects 433 single-byte corruptions, short and long
targets and each wrong symbol or addend. [census.json](census.json)
includes the raw target, placements, alternate edges and controls.
This restricted comparator emits only 181 of the expected 2,603 bytes
by extent. Compare the complete derived ordering separately with the
[typed vote key](../RE-001-node115-alt-vote-ordering/src/action.rs).
The [vote map study](../RE-001-node115-alt-vote-maps/) also finds the
176 + 128 split. Entry, tree search and ELF identity remain open.

## Reproduce

Run at repository root on Linux x86-64 with work/ available.
The verifier adapts the MIT vote search checker and imports the
[scan map comparison](../RE-010-i3919-exchange-scan-map/census.py).
Compiler arguments are in compile_search. No Cargo dependencies.
[offline.log](offline.log) contains the compiler identity, input hashes,
comparison and Rust tests for rank boundaries, empty and wrapped rings.

```sh
p=research/work-items/RE-001-node115-l1map-action-search
python3 -Bu "$p/census.py"
rustc +1.95.0 --edition=2024 --test "$p/search.rs" -o work/action-search-tests
work/action-search-tests --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial export used census.py --save, register.py --write and make catalogue.
