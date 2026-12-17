# RE-002 · Remaining drift sort, recursive median and reserve calls

Which compiler sections can be placed from a recursively identified caller,
an explicit self-reference or a complete independently linked helper? In
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
218 complete FDEs match 256,021/256,021 bytes after linking. The raw source
objects matched 249,777 positions before linking. This is Foundation
dependency evidence at baseline `1be086991fa0c2cfed7c72961074473ba3140f56`.

| Independent binding | FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| core drift::sort via a recursive caller | 132 | 232,153 | 237,009 |
| core median3_rec via self-calls | 51 | 11,696 | 12,616 |
| core small_sort_general_with_scratch via a unique helper | 1 | 1,490 | 1,568 |
| alloc do_reserve_and_handle via nearest finish_grow | 34 | 4,438 | 4,828 |

The [independent comparisons](linked-comparison.json) locate each complete
section in the [linked archive](linked-code.bin) by offset, length and
SHA-256. IDs extend the [original collection census](../RE-002-node115-collections-monomorph-census/census.json).
Each suffix gives the original hexadecimal start VA. The source symbol and
every relocation offset, type, addend and unlinked hash must reproduce the
census before linking. The replay calculates all 1,571 source fields from
the resolved symbol address plus the −4 addend minus the field VA. Each
GOTPCREL or PLT32 field must be zero in the object. The final comparisons
use no masks.

## Independent recursive callers

The [first sort comparison](../RE-002-node115-core-sort-link/README.md)
used a full compiler template for each quicksort witness. It left 132 drift
cases unresolved. The present replay retains its negative results and
excludes both its credited records and all 369 earlier quicksort witnesses.
For each new drift object the compiler names one quicksort symbol in all
four GOTPCREL calls. Its compiled quicksort counterpart has a direct PLT32
reference to this drift symbol, a GOTPCREL reference to itself, and named
panic_fmt and slice_index_fail imports.

The new evidence concerns those edges. The quicksort witnesses can have
different element comparison code. They receive no credit for reconstructed
instructions and the original element types remain unknown. The replay
requires the following independent facts before reading the drift operand.

1. Enumerate .text FDEs outside the measured set that have exactly one
   RELATIVE entry in .got. Screen for a call through that slot and a direct
   call into this drift cohort.
2. Decode each candidate from its actual FDE start to its end with GNU
   objdump. Require contiguous instruction bytes, one decoded direct call
   into the cohort, and a decoded recursive call through the function's
   own relocation-backed slot.
3. Require two RIP-relative references to panic Location records from
   `library/core/src/slice/sort/stable/quicksort.rs` at lines 77 and 71 in
   that order. The path names rustc commit
   `59807616e1fa2540724bfbac14d7976d7e4a3860`. The first reference precedes
   panic_fmt, the second precedes slice_index_fail. Both calls use unique
   GOT slots for the corresponding rechecked [sysroot bodies](../RE-002-node115-std-census/census.json).
4. Require a unique independent caller for every drift start. Use the
   caller's own slot for all four quicksort references in the rebuilt
   drift function. Named imports identify memcpy and memcmp.

All 132 predictions succeeded. For the earlier deferred case at 0x2ed2080
the distinct 1,719-byte FDE at 0x2eef110 calls itself at 0x2eef525 through
0x64e8b00 and directly calls 0x2ed2080 at 0x2eef771. This predicts the
four drift operands without selecting a generic type from the target
instructions. The comparison retains complete witness hashes, extents,
decoded call addresses, locations and compiler symbol references.

## Additional placements and controls

The 51 median pivot objects name their own compiler symbol three times
each. All 153 direct calls resolve to the corresponding FDE start. The
optional two memcmp references resolve from the named import.

The [allocation replay](../RE-002-node115-alloc-vector-link/rebuild.py)
and [growth replay](../RE-002-node115-vecdeque-growth-link/rebuild.py)
supply the verified allocator and handle_error bindings. The replay places
finish_grow across every same-size FDE, finding 37 complete matches. It
chooses the unique nearest match by VA for each of the 34 reserve calls.
All 34 predictions agree. The addresses of some reserve functions were
referenced by earlier callers. None of those caller operands or predictions
supply input to the reserve comparison here. The nearest-copy rule is an
observed placement pattern for this cohort.

Anonymous STT_SECTION references resolve to the actual sort4_stable and
sort8_stable helper symbols in the compiler objects. For one measured
small sort, 0x5405d30, its helper has a single complete match at 0x53e0600.
The other 23 have 8–10 same-symbol helper placements each. Only testing
all candidates against the target identifies each binding. Those separate
[search results](finite-comparison.json) reproduce 29,575 bytes from 28,765
initially equal positions in the [finite search archive](finite-code.bin).
They remain outside the 218 independently placed functions.

Redirecting one reference symbol to another existing slot or helper breaks
all 218 independent comparisons, changing 2,146 positions. The same
control breaks all 23 finite results, changing another 150 positions.
Generic type identities, the whole-node link and the original dependencies
outside these sections remain unresolved. No captured program was executed.

## Replay

Two clean builds used the original lockfile, Rust 1.95.0 (LLVM 22.1.2),
x86_64-unknown-linux-gnu, release optimization level 3, overflow checks,
ThinLTO, saved intermediates and offline Cargo. GNU objdump 2.47 decoded
the witnesses. GCC 16.2.1 and Ubuntu GCC 13.3.0 reproduced the independent
jemalloc thunk. Only linked Rust sections are distributed. They retain
the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

```sh
packet=research/work-items/RE-002-node115-sort-reverse-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

Pass an original collections harness build's
x86_64-unknown-linux-gnu/release/deps directory as `--deps` to reuse its
saved intermediate objects. Both builds produced these SHA-256 digests.

```text
e7924cb6c81f438c09550fff3e2aa2b10900c26d7186162ac3900592c6d6d8ca  linked-code.bin
699c0ed6ea106af21ce44a4e4443af048fc151647d97914fe4c481d0ee2f73a1  linked-comparison.json
d20f4efec3740c951151f26aacd20fd274f6903c1c7282abe6cc93ff1a588bc6  finite-code.bin
1323ee68e051b259c36c5a2c52309ebcabf39ba4b997744a84063ab09fa7755a  finite-comparison.json
```
