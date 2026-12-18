# RE-001 #3906 · History insertion at 0x3cdba10

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 098e03b3b4 plus this lane's insert-cleanup packet. Can the
[record helper](../RE-009-node115-abci-history-record-entry/) use the
ordinary base map with a 72-byte value? The full source and target streams
have the same 297 instruction positions, but unequal lengths. No byte
window or gate change. The names and inner fields remain inferred.

## Evidence

ELF VAs. The direct call at 0x420baff in the FDE beginning at 0x420b9c0
reaches [0x3cdba10, 0x3cdbf0f). This .text FDE uses a 32-row lower
threshold at 0x3cdba45 and the 64-row upper threshold at 0x3cdbb2b.
The move at 0x3cdbcde reads offset 64 and the following four vector
loads copy the first 64 bytes of the old value. The return slot receives
the old value on replacement and tag 2 at 0x3cdbdcf on insertion.
The bounds checks refer to base/src/l1_map/entry.rs at 64:17.

The source calls the MIT map from
[insert-calls](../RE-001-node115-foundation-l1map-insert-calls/) with
the inferred member map, optional word and height tree. The object uses
a 248-byte frame. The capture uses 216. Four references to the result
of BTree insertion at 0x3cdbdb2 explain the entire length difference.

| ELF VA | Operation | Target stack offset | Object stack offset |
|---|---|---|---|
| 0x3cdbda0 | result pointer | 0x10 | 0xd8 |
| 0x3cdbdb7 | null test | 0x10 | 0xd8 |
| 0x3cdbdbf | ring pointer | 0x18 | 0xe0 |
| 0x3cdbdc4 | index | 0x20 | 0xe8 |

Each uses disp8 in #115 and disp32 in the object. The inferred difference
is stack slot reuse. The frame allocation and release differ at 0x3cdba1a
and 0x3cdbdd9. The diagnostic checks those six operand pairs explicitly,
maps 28 internal jumps to instruction ordinals, and reads the 21 object
relocation fields with their expected symbol roles and target destinations.
It compares all remaining instructions byte for byte. The two 76-byte LSDAs
differ. All 11 call-site ranges, landing pads and actions agree under the
same instruction mapping. CFI and the final personality linkage remain open.

## Implementation and comparison

Run from the repository root on Linux x86-64 with rustc +1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-001-node115-l1map-history-insert
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two clean ThinLTO builds use the same 256-unit partition setting
and the compile-only allocator adapter of the sampler packet. The test
uses the system allocator and exercises 31/32, replacement at 64,
promotion at 65, and keys zero and u64::MAX. Only the host test runs.
[offline.log](offline.log) records commands, hashes and results.
[comparison.json](comparison.json) retains both complete bodies, operand
records and LSDAs. Controls alter the first opcode, call displacement,
result slot, branch, final operand and a call-site length. All are rejected.

The parent is an extent mismatch, 1,291 versus 1,279 bytes. There is no
aligned byte total for it. Following its actual relocation symbols gives
311/311 raw for ring search at 0x4555c40. The tree edge at 0x3709aa0
has 378/422 raw and 378/378 outside 11 four-byte fields. This is a
callee check only. Both helpers already have windows. Neither the twin
classification nor helper credit changes here. The tree's slots and
destinations are checked as operands, without recursive data or code
identity. The remaining seven direct helper extents differ, including
both 100-byte drops versus 314 in #115. No claim of exact field types,
vtable closure, linker settings or whole-node equivalence. Next, test
whether the vacant method's compilation unit determines reuse of the
result slot while preserving the separate cleanup calls.
