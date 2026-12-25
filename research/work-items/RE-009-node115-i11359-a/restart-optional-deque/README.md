# RE-009 #11359 · Restart +0x24a8 deque call and relocation closure

Storage / ABCI, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 36474aec17b0221f86512b2473952ea69f6bd590.
Static offline comparison only.

## Evidence

The other branch of ../restart-optional-tree takes owner +995 through
+1075 when the first qword differs from 2^63. With the R12 constant
established at +809, the normal path passes RBP+0x24a8 in RDI at +1085,
returns to +1090 and joins at +1264. Offsets decimal, ELF VAs below.

| Owner | Deque helper | Raw equal | With exact GOT operands |
|---|---|---|---|
|0x18802e0|0x24fe430|265/273|273/273|
|0x4854da0|0x585ed10|267/273|273/273|

The catalogue already counts these two rust-alloc windows. Use the
existing post-ThinLTO compiler body at offset 3578 and both relocation
records per helper from RE-001-node115-p06-l1map-readers. The prior
operand classification leaves the actual destination to check here.
Given the release slot independently established in restart-loop-bindings,
predict both signed GOTPCREL fields at k = 109 and 267 as
0x64df4a0 − 4 − (helper VA + k). Compare the other 265 bytes literally.
No masks. GNU readelf -Wr confirms the RELATIVE addend 0x635de30.
The load into R12 at +106 feeds the wrapped segment call at +164.
The first segment calls through RIP at +265. Owner +1119 uses the
same slot. All three clear EDX.

## Implementation and comparison

Interpret the four words as capacity C, buffer B, head H and length L.
The Rust fixture rotates and truncates a VecDeque of indices, then
emits each visited count address and release in order. The static walker
follows the actual target call, pushes, return and backing release.
Each slot j uses N at B + 40j + 8. Both zero and 2^63 skip the pointer
read. Otherwise release the following pointer with 24N bytes modulo
2^64. Afterward the caller reloads C and if nonzero releases B with
40C bytes even for an empty queue. The other 40-byte ring in
restart-ring-order instead reads +16 and multiplies by 96.

An exploratory standalone Rust dispose wrapper with repr(C) fields
u64, Option<Vec<[u64;3]>>, u64 compiled to 315 bytes with rustc
--edition 2024 --crate-type lib -O --emit=obj. That wrapper includes
backing disposal and is excluded from the helper comparison. The
comparison uses the existing complete compiler symbol above. No new
source build of that historical symbol or source type claim.

## Reproduce

Repository root, rustc 1.95.0 (59807616e), Python 3.12.3, GNU readelf
2.42, Capstone 5.0.7. Only the independent standard library fixture runs.

~~~sh
d=research/work-items/RE-009-node115-i11359-a/restart-optional-deque
mkdir -p work
rustc --edition 2024 -O "$d/queue.rs" -o work/queue11359
work/queue11359 >work/queue11359.txt
python3 -B "$d/deque.py" <work/queue11359.txt >work/deque11359.log
cmp work/deque11359.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

2,850/2,850 traces matched over C = 0..8, H and L = 0..C and five
rotations of absent, zero, one, seven and maximal counts. H = C and
maximal counts are arithmetic probes. The log retains both raw bodies,
differences, FDEs, instruction bytes, sample traces and SHA-256 over
concatenated Python repr((row,events)). Only two NOPs per helper were
unvisited. The comparison rejected an adjacent slot per copy and all
546 individual byte low-bit flips. Thirty instruction mutations changed
the events or hit unmapped state. The +192 shift mutation survived H=5
at C=8 because RCX was zero. H=8 detects it.

Two relocation-resolved, zero raw-equal and zero unmatched helpers.
No duplicate registration or gate requested. Assumes stable slots and
normal SysV returns. Allocator internals, unwind effects, real snapshot
application and recorded-root replay remain open. Next follow the two
post-join field calls at owner +1271 and +1283.
