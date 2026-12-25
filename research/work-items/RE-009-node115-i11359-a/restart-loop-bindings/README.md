# RE-009 #11359 · Which restart loop calls release nested allocations?

ABCI / storage, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4c3ae37133399e85c3e5b16b2be7de7a73edf786.

## Evidence

The [paired comparison](../restart-drop-pairs/README.md) allowed register
calls with unknown targets. Reuse the [entry graph](../restart-owner-flow/README.md)
for both 3451-byte FDEs at ELF VAs 0x18802e0 and 0x4854da0. Trace
each loop call register backwards across all reachable predecessors,
including back edges. Each has one defining load from 0x64df4a0.
GNU readelf -Wr confirms a single RELATIVE binding to 0x635de30.
This resolves six of seven register calls per owner. The remaining
+2308 destructor still depends on metadata.

## Implementation and comparison

Offsets are decimal from either entry. For each slice let C be the
address below, I the qword at RSP+96, N the qword at C. Zero N skips
the call. Otherwise RDI receives the qword at C+8, RSI receives the
listed size modulo 2^64 and EDX is cleared.

| Call | C at slice entry | Size | Additional skip |
|---|---|---|---|
|631|R14 − 8|N|none|
|785|RAX + 24 I + 8|N|none|
|1240|RAX + 32 I|24 N|N = 2^63|
|2191|R14 − 8|96 N|none|
|2467|RBX − 8|96 N|none|
|2539|RBX − 8|N|none|

For +1240 the unique reaching R12 definition is the high-bit constant.
Assume SysV callee saves and stable relocated slots. Require no side
entry after the start of each argument slice. Evaluate decoded operations
on synthetic memory and compare with the table, including zero, high-bit
neighbors, maximal qword and multiplication boundaries. An initial
evaluator missed LEA wraparound at 768614336404564651 × 24. The replay
retains this case. offline.log lists raw bytes, targets and 64 results
per owner (index, count, argument tuple or None for skip). Two changed
slot references, reversed zero guard, altered sentinel and three
changed shift amounts fail independently per owner.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42.
Static analysis only.

~~~sh
mkdir -p work
b=research/work-items/RE-009-node115-i11359-a/restart-loop-bindings
python3 -B "$b/loops.py" >work/i11359-repeat
cmp work/i11359-repeat "$b/offline.log"
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

128/128 slice checks passed, 14/14 mutations rejected. No masks, new
Rust windows or acceptance gate. Synthetic extremes test arithmetic,
without establishing feasible allocation sizes. No checkpoint execution.
Next trace how the two split ranges select element counts and starting
addresses for the paired 48- and 40-byte strides.
