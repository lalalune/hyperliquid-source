# RE-002 #11390 · Result collector at 0x5b70fb0

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Addresses are ELF VAs.

The [first shunt study](../RE-002-node115-alloc-p03-shunt-rows/README.md)
reproduced the 732-byte collector at `0x2354d60` and explicitly left
the other instance unmatched. Here the call at `0x50f91e6` in
`0x50f91b0` reaches `[0x5b70fb0, 0x5b712e4)`. The raw object has the
[alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
prefix `124f99aa73` and covers all 820 bytes of this second FDE.

## Distinguishing the two builds

The [probe](probe.rs) adapts the [earlier Rust harness](../RE-002-node115-alloc-p03-shunt-rows/rows.rs).
Two reverse adapters preserve the forward traversal and change the
boundary where Rust outlines the fold. Both calls now pass a pointer to
a three-word argument on the stack. For the first call the words are
the address of a local, the residual pointer at input offset 16 and the
address of that field. For the next call the same three words are
formed from the copied iterator state. The stack frame reserves 328
bytes. Removing both adapters restores the 732-byte collector.

A successful first item allocates 224 bytes for four 56-byte rows.
The loop advances by 56 and passes that stride with alignment 8 to
reserve. The layout model is a String and an L1Map of String keys and
String values. It agrees with all three library helpers below.

| Function | VA | Raw equal | Outside RELA |
|---|---|---:|---:|
| Result collector | 0x5b70fb0 | 781/820 | 776/776 |
| Reserve | 0x5963a10 | 132/142 | 130/130 |
| Element drop | 0x5b281e0 | 119/138 | 114/114 |
| Vector drop | 0x5b0d020 | 154/172 | 148/148 |

All four comparisons check complete compiler and FDE extents, CIE,
CFA, personality and LSDA. The collector FDE is at `0x13bf618` and
the eight call-site records are at `0x3f79f0`. Only the collector is
registered here.

## What the controls establish

Adding a word to the row changes the collector length to 891 bytes
and changes the vector drop. Replacing the inner String value with
u64 is more subtle. All 820 collector bytes still agree after placement
using the same destinations. But the resulting element drop has 500
bytes against the observed 138. The [driver](check.py) rejects that
build on the reference comparison. The collector alone cannot identify
the row type uniquely.

The separate fold in the probe has 636 bytes and models the calling
convention of the observed 904-byte function at `0x4fdd470`. The fold
body, input type, closure and error type are outside the claim. The
reverse adapters demonstrate how to reproduce the call layout. They
do not establish the original iterator expression.

The driver verifies the seven PLT32 and four GOTPCREL fields by
offset, role, kind and addend. It checks the observed GOT contents and
writes destination plus addend minus field VA at those fields only.
The [placed body](placed.bin) agrees in 820/820 bytes without masking.
[offline.log](offline.log) lists observed bindings. No link address is
predicted. [records.json](records.json) contains source hashes, raw
bodies, unwind records, relocations and all controls.

## Replay from repository root

Use the pinned node image, Python 3.14 and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu. The driver builds the
[allocator shim](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
as an rlib and emits application objects with ThinLTO, edition 2021,
opt-level 3, overflow checks and sixteen codegen units. It repeats the
build and rebuilds three controls. Neither node nor probe is executed.

```sh
p=research/work-items/RE-002-i11390-shunt-rows-5b70fb0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_shunt_rows_5b70fb0_115.py
python3 tools/byte_window_overlaps.py
```

The tests reuse the recorded objects without Rust. They validate the
shard, perturb every byte and binding, damage RELA and unwind metadata
and reject all three control builds.

## Integration with the checked-rows comparison

The [checked rows](../RE-010-node115-exchange-checked-rows-5b70fb0/) at
the same FDE are already a Foundation rust-alloc dependency. Their
[previous registry entry](prior.json) and the new probe agree on all 820
unplaced bytes and all 11 relocation offsets, kinds, addends and widths.
The placed comparison supersedes that entry and keeps it as
`prior_candidate`. The original packet stays intact. This adds no
function or extent to the coverage denominator.
