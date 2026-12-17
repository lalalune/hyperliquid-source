# RE-002 · RawVec growth and disjoint queue cleanup calls

Foundation utilities on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `de9fee494` contains nine partially compared queue growth FDEs.
Five RawVec helpers were previously recorded as anchors outside that registry.
None of the 14 bodies overlaps the recursive insertion packet from #8309.

| Full .text FDEs | Count | Original equal | Linked equal | Mask |
| --- | ---: | ---: | ---: | ---: |
| RawVec grow_one | 5 | 472 | 500 | 0 |
| VecDeque grow, unique cleanup | 5 | 683 | 740 | 0 |
| VecDeque grow, ordered pairs | 4 | 540 | 576 | 0 |

## Evidence and inference

The [growth harness](../RE-002-node115-vecdeque-growth-link/rebuild.py)
uses Rust 1.95.0, the locked collection workspace, four additional CopyU32
sizes and saved ThinLTO objects. Its earlier independent comparison supplies
the set of previously observed helper starts and source symbols. Its finite
report contains the earlier trial results for the nine queues. That report
is never loaded here. The present method was developed with prior knowledge
of those results, so this is a retrospective disjoint explanation.

* Recheck allocator helpers, including the eleven-byte wrapper from the local
  jemalloc build, dynamic import slots and the unique handle_error slot.
  Link all 38 finish_grow FDEs again. Each of the five measured RawVec
  specializations has one compiler symbol from the earlier anchor set.
  Predict the PLT32 call to the nearest complete same-symbol finish_grow
  extent among 37, plus its GOTPCREL handle_error call. Recheck the other
  80 RawVec helpers in full as well.
* Read the loader's relative GOT entries. The compiler reference from a
  particular queue layout leads to 36 or 43 possible grow_one slots.
  Disassemble disjoint direct and indirect call sites using Capstone 5.0.7.
  The 286 collection windows and all five measured RawVec FDEs are excluded.
  Restrict the caller survey to complete 256–2048-byte FDEs. The witnesses
  comprise 16 distinct queue callers and 51 distinct RawVec callers.
* Compare the lengths and ordered external call or jump targets of the
  direct cleanup functions seen at those sites. Restrict these signatures
  to the observed 139, 155, 171, 297 and 298-byte shapes. For five queues,
  only one candidate slot has any matching witness. For two pairs, two
  slots survive. Predict increasing order of the earliest corresponding
  cleanup addresses on each side of each pair. Swapping the two choices
  fails in each direction. This local ordering hypothesis does not imply
  a global linker order.
* Record every selected reference and matching witness in
  [linked-comparison.json](linked-comparison.json). The queue compiler
  symbol is a compatible specialization. The underlying concrete node
  type remains unknown. Predict all placements before comparing measured
  bodies. The unmodified and linked sections share offsets in
  [source-code.bin](source-code.bin) and [linked-code.bin](linked-code.bin).

The 32 GOTPCREL and five PLT32 fields all have addend −4. Offsetting any one
binding by eight fails the complete raw check, with 38 differences over 37
controls. Four swapped-pair controls differ at seven bytes. No field is
masked. These results do not establish any of the 48 outer helper placements
from #8298. For example, the cleanup at `0x3935f50` is shared by callers of
`0x455e2d0`, `0x4560560` and `0x4560f20`. The two candidate slots from
that signature cannot uniquely bind the three FDEs. No credit is taken for
those, for the caller witnesses, or for whole-library equivalence.

## Offline replay

```sh
p=research/work-items/RE-002-node115-deque-cleanup-order-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass `--deps` pointing to the modified growth harness's release deps
directory for a saved-object replay. A clean second build reproduced
all three outputs. A mixed pre-existing object directory was rejected
for duplicate symbols. The captured node was never executed.
