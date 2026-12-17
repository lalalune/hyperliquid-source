# RE-002 · Alloc helper bindings behind L1Map entries

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation utilities, Rust alloc. Baseline `1b0fa975c` has the same
48 new helper records as #8298. The [queue order comparison](../RE-002-node115-l1map-queue-order-link/README.md)
covers five of those. This packet addresses the other 43.

| Whole .text FDEs | Count | Before | After | Bytes | Remaining mask |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Exact](linked-comparison.json) | 7 | 1,836 | 2,051 | 2,051 | 0 |
| [Partial](partial-comparison.json) | 36 | 10,641 | 11,524 | 11,894 | 416 |

## Disjoint reference evidence

The [parent build](../RE-001-node115-l1map-pairs/README.md) supplies
the Rust 1.95.0 compiler sections and symbols. Recheck all 134 sections
and their complete relocation lists, including both queue and tree
methods. Exclude all 48 new helpers from the pool of disjoint witnesses.
The 86 other paired FDEs agree on shared import and internal addresses.
The data references also agree within each object region. Check the
compiler's literal bytes or the complete file path and Location metadata
before using these local anchors. No paired dispatch earns new credit.

1. Decode disjoint calls with Capstone 5.0.7. Fourteen bounded intervals
   determine local growth GOT entries by order. The first unusual gap
   contains a 159-byte grow between two required layouts of 164 and
   144 bytes. A second interval has one fresh slot for two callers.
   Its 152-byte layout excludes the 144-byte specialization. In the
   third region, when a parent dispatch shape and queue symbol have a
   unique first-region counterpart, reuse its predicted growth entry.
   Validate all 21 resulting .rela.dyn destinations against the grow
   sections in the separate owner objects. Zero their compiler fields
   for this layout check only. No grow displacement enters a prediction.
2. Read the two direct calls in the separate dispatch FDE by role.
   Their order varies. Each of five measured insertions shares a
   compiler BTreeMap drop symbol with the tree insertion from the same
   dispatch. The first of its two calls gives the queue cleanup. In
   two cases the second call leads elsewhere.
3. For these five queues, the pair of 284-byte dispatches and two
   remaining 271-byte helper bodies, bind wrap_copy from a separate
   compatible insertion in the same region. The 271-byte case uses
   a fixed representative per region. The others use the nearest
   disjoint matching layout within 64 KiB. Each sibling must call the
   same local wrap_copy twice. Rebuild the whole called function with
   its compiler memmove references. At `0x454b210`, two more distant
   siblings both name a different callee. Substituting it fails in four
   bytes. The 271-byte helpers still lack an independent growth slot.
4. A plausible extension fails for the two 386-byte dispatches. Their
   insertion bodies share unlinked bytes with the 284-byte cases but
   use a distinct wrap_copy compiler symbol. Substituting the shorter
   dispatches' callees fails in four bytes at `0x24ba180` and six at
   `0x57efdf0`. These references stay open. The diagnostics retain the
   mismatch offsets. The first exploratory check assumed the tree call
   always came first and failed on these dispatches. The replay now
   checks both destinations by compiler role.

## Raw checks and remaining work

Construct [linked-code.bin](linked-code.bin) and
[partial-code.bin](partial-code.bin) from [source-code.bin](source-code.bin).
For the seven exact bodies fill all 61 compiler fields. For the other
36 fill 232 fields and retain the original four-byte fields at 42
cleanup calls, 40 wrap_copy calls, 14 recursive insertions and eight
growth slots. The remaining 370 raw differences are recorded alongside
those masks. The recursive bodies already use some of these outer calls
as evidence. They cannot establish a reverse binding by themselves.

Reproduce the CIE and CFI programs and 1,300 bytes of exception tables.
All 293 individual reference perturbations by eight bytes fail with
300 differences outside remaining masks. Every one-byte shift fails.
A separate audit reconstructed both archives and checked body hashes,
IDs and original target hashes. No new input or candidate selected by
raw equality enters the exact set. These are local predictions. They
do not identify unique application types or a complete matched crate.

## Offline replay

```sh
p=research/work-items/RE-002-node115-l1map-helper-bindings-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two independent sets of saved ThinLTO objects reproduced all five
outputs with `--objects`. Two focused collection census tests checked
negative controls and harness restrictions. No captured node execution.
