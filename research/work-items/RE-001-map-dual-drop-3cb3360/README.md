# RE-001 #3906 · Which allocations does 0x3cb3360 release on a duplicate?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree fa03cfabbd. Static analysis only. No acceptance change.

## Evidence

The complete .text FDE spans ELF VAs [0x3cb3360, 0x3cb355d).
Five direct calls at 0x37469b6, 0x374de47, 0x377d1d8, 0x37824b4 and
0x37b5516 enter this body. The adjacent test at 0x3cb33b0 compares
the first eight bytes of rows 208 bytes apart. On equality, 0x3cb33df
sets rbp to the first row plus 104. The load at 0x3cb33e3 resolves
through slot 0x64df4a0 to 0x635de30. Both frees use that address in rbx.

| Capacity offset | Pointer offset | Skip condition | Size in bytes | Call |
|---:|---:|---|---:|---|
| 56 | 64 | zero | capacity × 8 | 0x3cb340f |
| 96 | 104 | high-bit sentinel or zero | capacity × 32 | 0x3cb3429 |

The two loads are at 0x3cb33fc and 0x3cb3411. The second comparison
uses r13, the sentinel 0x8000000000000000. The loop advances by 208
at 0x3cb33f0. The unique case compares length against 64 at 0x3cb3430.

## Implementation and comparison

[value.rs](value.rs) uses an explicit C layout for a value containing
a vector and an optional vector. Rust tuple layout failed the offset
assertions for the same fields. The model uses a u64 key, placeholder
arrays for unknown fields and the fixed adjacent scan in the
[SmallMap reconstruction](../RE-001-map-row-variants-3cbae00/README.md).
It makes no claim for the JSON schema or the types of the freed elements.
[models.rs](models.rs) includes a control with 24-byte elements in the
second vector. That constructor has 513 bytes and fails the extent check.

Two independent rustc 1.95.0 ThinLTO builds, 16 codegen units, opt-level
3 and overflow checks yield the same [object body](bodies.bin) and
[record](census.json). One relocation-qualified constructor, zero raw
matches. 469/509 bytes agree raw and 465/465 agree outside 11 four-byte
PLT32 and GOTPCREL operands. [census.py](census.py) checks destinations,
GOT slot bindings, FDE instructions and 44 LSDA bytes. Only the CIE delta,
PC and LSDA pointer are skipped in the FDE. Removing or adding one byte
and flipping the low bit of each byte separately all fail comparison.

The insertion sort call at 0x3cb350f reaches 0x43722b0. Following the
compiler symbol gives 252/256 raw bytes. The remaining GOTPCREL field
at +71 loads the memcpy import via 0x64df508. This is an uncredited
callee check. Its unwind data, other helper bodies, CIE/personality,
actual allocator implementation and ELF placement remain open. Neither
a vtable nor a literal operand occurs in the constructor. The cleanup
call at 0x3cb3535 reaches 0x3cf4040, whose separate vector loop uses
the same offsets at 0x3cf407c and 0x3cf4094, and the same shifts at
0x3cf408b and 0x3cf40a7. Negating the second capacity and branching on
overflow skips the sentinel. The compiled cleanup agrees on 151/159
bytes raw and 151/151 outside the two allocator fields. The deque
cleanup at 0x3cf9d20 matches 77/92 raw and 76/76 outside four fields.
Both are uncredited checks following the exact constructor symbols.
Their unwind metadata remains open. Next check which segments the
deque destructor at 0x458b600 visits on wrapped storage.

## Reproduce

From the repository root on Linux x86-64 with fresh build directories.
Only synthetic tests execute. See [offline results](offline.log).

```sh
p=research/work-items/RE-001-map-dual-drop-3cb3360
mkdir -p work
bash "$p/build.sh" i8d2
bash "$p/build.sh" i8d3
python3 -B "$p/census.py" work/i8d2 work/i8d3
objdump -d -Mintel --start-address=0x3cb3360 --stop-address=0x3cb355d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x43722b0 --stop-address=0x43723b0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3cf4040 --stop-address=0x3cf40df artifacts/node/115/hl-node
cargo +1.95.0 test --offline --locked -j3 --manifest-path work/i8d2/model/Cargo.toml -p small_map --target-dir work/i8dtest
readelf -rW artifacts/node/115/hl-node | grep 64df508
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate compiler bytes and records. To register from
the preceding tree, stage this packet, run `python3 -B "$p/register.py"`
and regenerate with `make catalogue`.
