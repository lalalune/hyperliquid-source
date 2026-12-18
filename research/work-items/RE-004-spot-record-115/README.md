# RE-004 #3908 · Which records are released when spot conversion unwinds?

Assets caller, Rust core dependency. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 43381b3b55 with the sibling [product model](../RE-004-spot-product-115/product.rs)
identified by SHA-256 in [offline.log](offline.log). Static comparison of one
compiled body. One dependency registration at 0x46e9fc0. No gate change.

## Reproduce

Run at the repository root on Linux x86-64. The log records rustc 1.95.0,
LLVM, Python, Capstone and pyelftools versions and source hashes.

```sh
p=research/work-items/RE-004-spot-record-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x46decb0 --stop-address=0x46df161 "$elf"
objdump -d -Mintel --start-address=0x46e9fc0 --stop-address=0x46ea01f "$elf"
```

[replay.sh](replay.sh) appends [record.rs](record.rs) to product.rs to
take the address of the same 296-byte record's destructor. It uses the
b19 locked offline jemallocator build, two independent ThinLTO builds
with opt-level 3, four codegen units and checked arithmetic, then a
separate Rust test binary. Only the tests run. Initial evidence capture
used `bash "$p/replay.sh" --write > "$p/offline.log"`. No captured execution.

## Observed control flow

ELF VAs, exclusive ends, actual FDE lengths. The spot caller 0x3d19aa0
passes the output of 0x46decb0 to 0x46e0fe0 as checked in the sibling
packet. [verify.py](verify.py) decodes the call-site table of
0x46decb0..0x46df161. All six protected ranges have action zero. The
two indirect conversion calls use slot 0x64e4ed8 resolving to 0x3c4b1a0.
Four other ranges reference the Location at 0x6487460
(`l1/src/qtys/mod.rs` 835:1) and slot 0x64e4ea8 resolving to 0x4524e40.

| Protected starts | Landing pad | Cleanup after the current record |
| --- | --- | --- |
| 0x46deddf, 0x46df0b1, 0x46df0f5 | 0x46df11c | Release second input via saved RSI + 296 |
| 0x46ded6f, 0x46df08f, 0x46df0d3 | 0x46df12b | Release first result only when its low tag differs from 2 |

The calls at 0x46df124 and 0x46df133 pass RSP + 40 to 0x46e9fc0.
The second pad checks RSP + 336 and replaces the saved pointer with this
address for a live result. The shared call at 0x46df154 uses the saved
pointer. Both paths reach the call to 0x63f0a50. These pads describe
exception unwinding. Ordinary returned errors have separate inline cleanup.

## Implementation and comparison

0x46e9fc0..0x46ea01f checks the word at +192, skipping the allocator on
zero or the high-bit-only sentinel. Otherwise it passes pointer +200,
capacity shifted left five and flags zero. Tag 2 at +56 skips the second
release. Otherwise the same capacity checks apply at +96 with pointer at
+104. This supports the model of an optional buffer followed in drop
order by an optional enum containing a second optional buffer of 32-byte
elements. The tests exercise absent, empty and allocated buffers across
both variants and the absent enum. The Rust model assumes valid ownership.

[records.json](records.json) preserves the caller LSDA table, FDE addresses,
raw object bytes, CIE, CFI, RELA, hashes and differences. [bodies.bin](bodies.bin)
contains one unmodified compiler body. The twin leads come from
[RE-001](../RE-001-node115-residual-twin-classes/twin-classes.json).
The earlier [risk packet](../RE-007-node115-risk-upper-cleanup-closure/README.md)
also describes 0x3cf0a00. All three full ranges give 87/95 raw and
87/87 outside the two four-byte GOTPCREL fields at offsets 39 and 89.
The call and tail jump both use _rjem_sdallocx, addend -4. Placement
against 0x64df4a0 (relative relocation to 0x635de30) gives 95/95 at
0x46e9fc0, 0x3cf0a00 and 0x50eed70 separately. CIE and CFI agree with
no LSDA. A shifted base fails for each. Of 95 individual byte flips per
range, the masked check misses precisely the eight operand bytes and the
placed comparison rejects all 95. No additional twin credit requested.

## Limits

This establishes a destructor compatible with the model. Identical
destruction does not identify the other callers' Rust types. No vtable
reference occurs in this body. Allocator internals, unwind runtime,
integrated linkage and whole-ELF identity remain open. Next reproduce
the map itself, including its two distinct landing pads and the ordering
of the checked product relative to the first balance update.
