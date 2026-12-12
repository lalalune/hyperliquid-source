# RE-002 · Placing Serde visit_u8 through an alternate decoder branch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The starting registry is the one on `43ecb91faba178f45e4abbb4bfe5174e86366a0d`.

The [comparison](linked-comparison.json) records 970 additional whole
functions with all 120,670 bytes equal. These comprise 529 entries from
the [defaults](../RE-002-node115-serde-core-visitor-defaults-census/)
and 441 from the [layouts](../RE-002-node115-serde-core-visitor-layouts-census/)
of serde_core 1.0.229. Their unlinked versions matched 102,660 bytes.
The [placed code](linked-code.bin) adds 18,010 equal positions, without
masks or changes to the earlier compiler sections.

## Why the earlier grouping missed these methods

The [first study](../RE-002-node115-serde-visitor-link/) grouped calls
to multiple defaults in one routine. A sequence loop may call only the
byte method. At 0x151ad7f the loop at 0x151ac80 calls 0x1509400 after
loading an unsigned byte. A dispatcher at 0x149ede0 also calls another
helper. Following the other branch exposes the visit_bytes specialization
at 0x14fd470. These distinct routines use the same expected-value table
at 0x63fbd60. This suggested testing whether such branches predict all
five destinations for other loops.

## Static comparison

1. Recompute the 4,321 visitors left after the five prior comparisons.
   Reserve the 172 visit_u8 witnesses used by the
   [type-label comparison](../RE-002-node115-serde-visitor-label-link/).
   Exclude its visit_bytes results from the witness pool. Clear all
   1,928 remaining visit_u8 bodies in a scratch copy **before** the
   instruction search, placement and address checks.
2. Find an outside dispatcher that reaches the candidate via two calls
   or jumps. Follow a different first branch to visit_bytes through two
   or three edges. Decode from each caller's unwind start. Require direct
   E8/E9 or indirect FF15/FF25 through a relocated, aligned GOT slot. All
   intermediate nodes are outside the visitor census. Disassembly proves
   static references. Dynamic reachability and concrete types remain open.
3. Use the previous one MiB locality bound. The compiled byte-slice method
   must be one byte longer, with an identical suffix after the last
   relocation. Of 1,240 length matches, 12 lack a matching suffix. Prefer
   fewer edges, then the smallest distance between the dispatch sites.
   Leave all 20 ties between distinct witnesses unresolved.
4. Check the witness against its original compiler section and authenticate
   its Expected table, Unexpected formatter, forwarding thunk, unique error
   template and error constructor. For each target use the five original
   relocation offsets and addends to compute new signed displacements.
   Fix every prediction before reading the withheld code for comparison.

Of 1,208 proposals, 589 matched through a two-edge alternative and 381
through three edges. All 4,850 controls shifting one destination by eight
bytes failed. The 238 rejected proposals retain 464 mismatched positions
in 28,070 bytes. There is no second choice after comparison. The scope is
this artifact. Exploratory runs compared path length, branch order,
proximity, and agreement among other visitor methods on this same image.
A common descriptor alone did not establish the right table. The rules
are a layout hypothesis and do not identify the historical build graph.

## Offline replay

Run with Rust 1.95.0, GNU objdump, Python 3.14, Capstone 5.0.7 and the
populated Cargo cache for the original three locked harnesses.
The first command checks all compiler roles and source objects. The
second uses the retained sections. The [offline log](offline.log)
records both. No node or harness executable ran.

```sh
p=research/work-items/RE-002-node115-serde-visitor-branch-link
python3 -B "$p/rebuild.py" --build-dir work/visitors-build
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
