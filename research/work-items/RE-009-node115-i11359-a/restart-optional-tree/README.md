# RE-009 #11359 · Restart tree with optional allocations

Storage / ABCI, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fb9b2c9fbcbdba5e04d36d78c3beeeec7415aeba. Static analysis only.

## Evidence

The two owners traced in ../restart-drop-pairs and ../restart-tree-drain
reach a third choice at +995. Catalogue byte coverage already identifies
the iterator specialization. This packet follows its caller through the
nested releases. All addresses are ELF VAs and instruction offsets decimal.

| Owner | Calls +1159 and +1249 | Join +1264 |
|---|---|---|
|0x18802e0|0x2444fa0|0x18807d0|
|0x4854da0|0x51e06d0|0x4855290|

Start at +995 with RBP the owner and R12 the preserved +809 constant
2^63. Equality at owner+0x24a8 selects the tree. The following words
provide root, height and count for populated roots. RDI = RSP+80
receives the result and RSI = RSP+8 addresses the cursor. The prior
tree had parent at zero. Here parent is at +352, edge index at +448,
occupied count at +450 and children at +456. The helper reads the
parent at +212 and edge at +532. Node releases use 456 or 552 bytes.

At owner +1200 the returned index selects a 32-byte slot from the
returned node base. Both 2^63 and zero suppress the pointer load and
release. Otherwise the next qword supplies RDI and the first word N
gives RSI = 24N modulo 2^64 at +1234. EDX is zero. The slot load
at +1184 and iterator loads resolve through 0x64df4a0 to 0x635de30.
Optional vector storage is an interpretation. Key and payload types
remain unknown.

## Reproduce

Repository root, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone
5.0.7 and GNU readelf 2.42. Only the standalone MIT fixture runs.

~~~sh
d=research/work-items/RE-009-node115-i11359-a/restart-optional-tree
mkdir -p work
rustc --edition 2024 -O "$d/tree.rs" -o work/tree11359
work/tree11359 >work/tree11359.txt
python3 -B "$d/check.py" <work/tree11359.txt >work/tree11359.log
cmp work/tree11359.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Rust recursively emits inorder yields and postorder frees with sparse
memory. Missing pointer cells check both skip cases. Compare the entire
event stream, stack restoration and cleared cursor against a static walk
of decoded instructions. The log gives FDEs, body hashes, visited bytes,
(fanout,height,phase), event counts and SHA-256 of Python list repr,
plus full sample traces. Null and allocated empty roots precede seven
shapes with five rotations of the nested counts. Low occupancy and
maximal count probe arithmetic only. Assume normal SysV calls, private
stack, stable release slot and well-formed cursor links.

## Results and limitations

74/74 matched, 742/938 helper bytes visited per copy. All 28 last-byte
low-bit changes to calls, branches, addressing, sizes and iterator output
failed comparison or reached unmapped state. No masks, new compiled
window or gate requested. Panic paths, allocator internals, checkpoint
application and recorded roots remain open. Next compare the non-tree
branch through its deque call and final backing release.
