# RE-009 #11359 · What do the two restart tree consumers release?

Storage / ABCI, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1b5989443c5905f230d63dc5edf7d70af4fe64ab. Static observations
and synthetic traces only.

## Evidence

restart-ring-order excludes the first sentinel. restart-drop-locations
compares static edges and duplicate location records. The catalogue
already names the 938-byte callees as BTreeMap IntoIter dying_next.
Here follow the actual arguments, outputs and releases across each call.
The log retains FDE addresses, hashes and all visited instruction bytes.
Coordinates are ELF VAs, offsets below decimal from the indicated entry.

| Owner VA | Callee VA | Calls consuming entries | Calls discarding entries |
|---|---|---|---|
|0x18802e0|0x24432e0|+708, +794|+982|
|0x4854da0|0x51dcf80|+708, +794|+982|

For leading qword 2^63 the owner paths [387,809) and [809,995)
use fields +0x2468 and +0x2488 respectively. Interpret the next three
qwords as root, height and remaining entries for a non-null root.
The caller passes output at RSP+80 and cursor at RSP+8. The callee
decrements remaining at cursor+64 on nonempty steps. At +673 it returns
node, height and slot via output. A zero first word terminates iteration.

Only the first consumer reads N at node + 8 + 24 times slot and
when N is nonzero releases the next qword's pointer with size N.
Both consumers release exhausted nodes through the iterator. At +550
the child is released before returning its parent's entry. At +261
and +296 the final chain is drained from child to root. Height zero
selects 496 bytes, positive height selects 592. The trace follows
both RBX definitions (+226 and +496) and the RIP call through
0x64df4a0 with RELATIVE addend 0x635de30. All releases clear EDX.

## Implementation and comparison

Compare decoded instruction effects with recursive inorder enumeration
and postorder node disposal. Synthetic nodes store parent at +0, edge
index at +492, occupied count at +494 and child pointers from +496.
Every third payload has zero size. The second fixture omits payload
memory entirely. Assume normal SysV returns, stable relocation and
private scratch space. Null roots leave three scratch words unspecified.
An initial read of unmodeled scratch at RSP+16 stopped the analysis.
The replay supplies 0xbad for each such word and checks no release occurs.

Log columns are payload mode, fanout, height, event count and SHA-256
of the Python event list representation. Full sample traces show
yield(node,height,index), free(pointer,size) and end. Fanout zero
denotes a null root. Fanout one denotes an allocated empty leaf.
Heights eight and nine exercise unrolled descent. Low fanout is a
structural probe without a claim of reachable B-tree occupancy.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42.
No captured executable run.

~~~sh
d=research/work-items/RE-009-node115-i11359-a/restart-tree-drain
mkdir -p work
python3 -B "$d/drain.py" >work/drain11359
cmp work/drain11359 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

36/36 complete traces matched, visiting 742/938 instruction bytes in
each helper. Twenty one-bit controls changed call displacements, value
addressing, release loads, sizes or result storage. All failed the
comparison or referenced unmapped synthetic data. The +277 mutation
survived a multilevel case whose final node was internal. The retained
leaf-only test detects it. No masks, new compiled comparison, registry
addition or acceptance gate. Panic paths, unwinding, real checkpoint
application and recorded-root validation remain open. Next follow the
third sentinel consumer at +995 and its different nested size rules.
