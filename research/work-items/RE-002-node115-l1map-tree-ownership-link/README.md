# RE-002 · BTree entry ownership via disjoint users

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation utilities, Rust alloc. This packet replaces the fourteen
393-byte BTree entries left [partially placed](../RE-002-node115-l1map-helper-bindings-link/partial-comparison.json)
behind #8298. The original compiler sections match 4,889 bytes.
The preceding placement matches 5,334. All 5,502 bytes now compare
equal without masks, including the last 42 PLT32 operands at +90,
+356 and +375.

## Independent cleanup selection

The earlier [recursive insertion proof](../RE-002-node115-l1map-insert-recursing-link/README.md)
used the three fields of each outer caller as evidence. Reversing that
table would be circular. This replay uses its compiler object reader,
cleanup signatures and literal-order functions only. No earlier inner
target address, binding or comparison is an input.

1. Parse the parent Rust 1.95.0 build again. Verify the earlier eight
   placed references in each BTree entry by rebuilding its partial
   section. Exclude **all 48** parent helper FDEs and all fourteen
   4,184-byte recursive candidates from the direct-reference census.
   Decode prospective direct calls in their complete surrounding FDEs
   with Capstone 5.0.7.
2. Each paired 332-byte dispatch has at least one user with a second
   call no more than 24 bytes before the dispatch call. That earlier
   call reaches a 984- or 1,192-byte helper. Follow its calls to a
   308- or 388-byte operation containing two stride constants of 56.
   Its tuple cleanup accesses offsets 24, 32 and 40. The 32 paths
   agree on a single tuple cleanup per dispatch. The stride excludes,
   for example, a separate 64-byte layout with the same external calls.
3. Match the ordered external targets and arithmetic constants of
   those tuple functions to element cleanup functions starting at
   offset zero. Require a disjoint 1,508- or 2,240-byte caller for
   each external definition. Preserve address order in groups of two.
   These identify the first cleanup call. For the second, use definitions
   within 512 KiB of the BTree entry. Eight cases have one local
   definition, four follow parallel section order and two require the
   reference census. In those two cases exclude definitions named by
   dynamic relative relocations and those with unrelated outside users.
   One pair shares a 488-byte owner shape and one has no outside caller.
   The [report](linked-comparison.json) retains the alternative addresses
   and the disjoint paths. The ordering and ownership assumptions are
   specific to this linked artifact.

## Independent recursive callee and outer comparison

Read the 4,184-byte whole section by its external compiler symbol.
Use the independently determined element cleanup and the parallel
tuple cleanup order. The previous partial placement identifies the
node.rs Location anchor and allocation error slot via other callers.
Combine those with verified literal blocks, sysroot anchors and memory
imports. Assign all 57 compiler operands of each recursive definition.
Require a **unique entire linked helper** among all same-length .text
FDEs. The fourteen results are distinct. Their CIE and CFI programs
and 1,848 bytes of LSDA agree. None earns additional code credit.

Only now apply the resulting helper addresses and both cleanup
addresses to each original [compiler section](source-code.bin).
Construct every [linked outer section](linked-code.bin) before
reading any measured outer body. All 154 individual perturbations
by eight bytes fail at 158 bytes combined. Substituting each other
recursive address or cleanup candidate yields 199 additional
rejections with 684 differences. One-byte shifts fail for all
fourteen FDEs. Check the outer CIEs, CFI programs and 672 LSDA bytes.

## Offline replay and limits

```sh
p=research/work-items/RE-002-node115-l1map-tree-ownership-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two independent ThinLTO object sets reproduced all three files with
`--objects`. An initial auxiliary audit used the wrong caller key.
The corrected audit reproduced the outer and recursive code hashes
from compiler sections and verified that the five placement packets
partition the 48 newly registered #8298 helpers without duplication.
Both focused collection tests passed. The captured node was never
executed.

The 34 queue and 14 BTree helpers from #8298 now cover 15,300 equal
bytes in that bounded group. This does not establish every entry
dispatch, unique application types, complete rust-alloc, or whole-node
equivalence.
