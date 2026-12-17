# RE-002 · Rust VecDeque growth and allocation calls

Static evidence for Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `1be086991fa0c2cfed7c72961074473ba3140f56`.

How many complete growth functions can be linked using predictions made
before comparing each body? The [independent placements](linked-comparison.json)
match 12,880/12,880 bytes across 109 registered FDEs. A second,
[finite search](finite-comparison.json) finds an exact byte sequence for each
of 170 additional FDEs by comparing multiple complete link candidates. Those
170 remain outside the independent count. Seven predictions failed.

| Cohort | FDEs | Equal before linking | Equal after linking |
| --- | ---: | ---: | ---: |
| RawVec::grow_one, nearest validated finish_grow | 71 | 6,721 | 7,100 |
| VecDeque::grow, held-out caller uses both symbols | 2 | 269 | 293 |
| VecDeque::grow, adjacent GOT entry | 3 | 410 | 442 |
| VecDeque::grow, forced by GOT order | 33 | 4,751 | 5,045 |
| VecDeque::grow, finite search only | 167 | 23,904 | 25,723 |
| VecDeque::push_back_mut, finite search only | 3 | 251 | 262 |

## Source and relocation evidence

The [replay](rebuild.py) copies the locked [collections harness](../RE-002-node115-collections-monomorph-census/harness)
to a temporary directory, omits unrelated sort and B-tree exercises, and adds
CopyU32 array lengths 2, 8, 12 and 14. These provide the 8-, 32-, 48- and
56-byte elements with four-byte alignment needed for seven calls. Another
call uses the compiler's std RawVec specialization for Vec<u8> and String.
The rebuild reads complete compiler function sections, including aliases on
the same section. Every original source hash, relocation offset, kind and
addend must reproduce the [collection census](../RE-002-node115-collections-monomorph-census/census.json).
Each result keeps that census ID. The final component of the ID gives the
hexadecimal start VA. Each record locates its bytes in the corresponding
[linked archive](linked-code.bin) or [search archive](finite-code.bin).

The [allocation replay](../RE-002-node115-alloc-vector-link/rebuild.py)
independently identifies the memcpy and memmove imports and the jemalloc
GOT entries. The sysroot [handle_error record](../RE-002-node115-std-census/census.json)
is rechecked against its original object, relocation fields and full FDE.
The unique RELATIVE entry for that address supplies its GOT slot. Helper
attribution retains the earlier relocation-qualified comparisons. No extra
byte credit is taken for these prerequisites.

Two compiled finish_grow templates reproduce 38 complete .text FDEs using
only the four allocator slots. For grow_one the replay first chooses the
nearest same-symbol finish_grow by VA, rejects ties, then emits the direct
call and the handle_error GOT reference. This finds 85 whole helper FDEs,
71 in the measured census cohort. These helpers have 422 GOT entries.
Multiple aliases can identify the same helper, and one helper can have
many slots. Each eligible slot comes from a RELATIVE relocation in .got.
The replay never extracts an operand from the body under comparison.
The compiler must provide a zero four-byte field, addend −4 and either
PLT32 for the direct call or GOTPCREL for the indirect references. The
final equality checks apply no mask.

## Identifying the slot

The 205 grow functions use 16 distinct unlinked bodies. The compiler
provides 38 corresponding named specializations. For each template the
replay enumerates slots for the exact compiled helper symbols, including
aliases, before comparing the caller. The name chosen by the original
census need not identify the only possible element layout. Fifteen of
the 38 independent deque placements use a different compiler symbol with
the same source bytes and relocation geometry. All eligible names and
bindings are retained. No high-level element type is claimed.

* Two held-out caller FDEs at 0x1547530 and 0x16635b0 separately reference
  the deque and an eligible allocation helper. The paired references
  predict both growth calls.
* In three other units a single GOT slot identifies each deque. A held-out
  caller references that slot, and the next entry is a compatible grow_one
  binding. The replay tries precisely that entry for each prediction.
* A contiguous run of 57 slots between the calls in FDEs 0x57ef980 and
  0x5824c60 has 13 interleaved witnesses outside the collection cohort.
  Their growth references are strictly increasing. The hypothesis is
  that new allocations of GOT entries in this region follow first use.
  The replay assigns the remaining 44 slots in order to a subsequence
  of 89 eligible census callers. It computes the earliest and latest
  possible caller for each slot subject to symbol compatibility and
  the held-out boundaries. Those bounds coincide for 33 slots. All
  33 predictions agree with the complete caller bytes. The other 11
  assignments remain ambiguous under this rule.

The local placement rules were inferred on this ELF. They are hypotheses
about its layout without any guarantee on another build. All witness
addresses, call offsets, FDE lengths and hashes are retained separately.
No witness is measured as a new independent caller in this packet.

## Failures and controls

All 205 growth calls have exactly one byte-equal binding among 8,883
precomputed slot trials. Three push_back_mut functions have one each
among another 64 trials. One of their callees is a separately searched
FDE at 0x455df30. The finite search uses the target equality result to
choose a binding and cannot by itself establish the original link map.

Choosing the first slot at the nearest compatible helper succeeds for only
13 of 205 growth calls and none of the three pushes. A separate wrong
binding, preferably a different slot for the same helper, breaks every
accepted comparison. It changes 354 positions across the independent
archive and 332 across the search archive. The seven grow_one negatives
at 0x1437200 and 0x474e2d0 through 0x474e500 differ at offsets 54–55 of
the finish_grow call. Nearby 206-byte variants in the [Wave 4 census](../RE-002-node115-thinlto-wave4-census/census.json)
remain outside this harness's same-symbol placement rule. Their provisional
attribution does not replace the failed predictions.

## Replay

Two clean offline release builds used Rust 1.95.0, x86_64-unknown-linux-gnu,
ThinLTO, optimization level 3, overflow checks and saved intermediates.
GCC 16.2.1 and Ubuntu GCC 13.3.0 reproduced the independent allocator
wrapper. The Rust instruction bytes retain the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

```sh
packet=research/work-items/RE-002-node115-vecdeque-growth-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

Pass the resulting x86_64-unknown-linux-gnu/release/deps directory with
`--deps` to reuse a saved build of this modified harness. Both compiler
runs produced these SHA-256 results.

```text
5424654f80cd6de3e754dfdcb9edd65bbab95189ca61071fce22d3b55f3e621b  linked-code.bin
4f0ee5aa6b7036afd664a6c889f31d50db66dc3c6746e9469b38449609a8b193  linked-comparison.json
2bf97bfa26bf46964913727e9e899a0cb549f218e01ba304430a4c9b0b12e845  finite-code.bin
3fff319d5605fa90d440d65ed5992686a091f1e0c99139f628f64e394683f064  finite-comparison.json
```

No captured program was executed. The original Cargo graph, full sysroot
dependencies and whole-node equivalence remain open.
