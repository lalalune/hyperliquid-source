# RE-002 · Paired queue and tree siblings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rebuild four more Rust alloc entries that retained compiler
relocations. The original [source sections](source-code.bin) match
the registered Wave 4 and Wave 12 hashes. Place their six shared
data and code references and five cleanup references per caller.
Raw equality rises from 1,218 to 1,392 of 1,392
[linked bytes](linked-code.bin) without a mask.

## Independent references

* [Replay](rebuild.py) excludes all four measured FDEs from the
  witness reader and the direct branch census. Each measured
  caller has one observed dispatcher and a separate sibling queue.
  Match that queue to the 289- or 296-byte compiler section from
  [L1Map pairs](../RE-001-node115-l1map-pairs/README.md) and read
  its destructor. Validate the complete disassembly of every
  branch witness.
* Screen recursive definitions within 16 MiB before each tree
  entry by their unplaced compiler sections, excluding only the
  compiler's own fields. Require seven direct cleanup calls to
  the sibling queue's destructor. This identifies one candidate
  in each case. Fully place and verify every selected recursive
  section including all 222 helper fields. This step does not use
  the earlier recursive placement reports.
* Use the sibling destructor for the first drop. In two cases
  there is no local equivalent. Reuse the same destructor for
  the second drop then. Otherwise require a 139-byte equivalent
  with matching argument displacement, call destinations and
  constants, and at least three other distinct callers. This is
  a local sharing hypothesis. Preserve every eligible candidate
  and its disjoint references in [the report](linked-comparison.json).
* Check shared allocator and panic slots and the local assertion
  data against the separate paired entries and the sysroot table.

## Verification

Construct all four predictions before reading a measured body.
Apply 20 GOTPCREL, 8 PC32 and 16 PLT32 fields. Each one-byte
shift fails. Every individual field perturbation by eight fails,
changing 45 bytes combined. The four alternate helper controls
fail in 11 bytes combined. Verify unwind profiles including 192
LSDA bytes.

```sh
p=research/work-items/RE-002-node115-btree-entry-siblings-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved object sets reproduced all three hashes with `--objects`.
Separate verification rebuilt the fields and checked IDs, original
source and target hashes and disjointness. The two focused collection
tests passed. This does not establish every compiler alias, type or
indirect caller. No captured executable was run.
