# RE-004 #3908 · Perpetual price record at 0x3c42660

The assets comparison covers one Linux x86-64 node #115 function, ELF VA
[0x3c42660,0x3c4287e), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 99dbb52ccc. This extends the layout and conversion work in
RE-004-i3908-b5-prices-at-precision and the 545-byte near miss reported in
RE-004-i3908-b18-leg-market-and-totals. One relocation-qualified match,
zero raw-identical bodies, zero unmatched selected bodies. No gate change.

## Reproduce

From the repository root on Linux x86-64, with rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-004-perp-price-record-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x3c42660 --stop-address=0x3c4287e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c42371 --stop-address=0x3c423b1 artifacts/node/115/hl-node
```

The replay builds two independent sets of objects under work/ and runs only
new Rust tests and static readers. No captured code runs. The original
capture of the comparison used `bash "$p/replay.sh" --generate >"$p/offline.log"`.
The optional registry operation is `python3 -B "$p/census.py"` then
`make catalogue`. No Cargo dependencies. The test and layout inputs are
identified by hash in offline.log.

## Observations

The .text FDE at index 66850 spans 542 bytes. Its next index is two bytes
past the end. The target CIE and the object CIE agree. The FDEs agree from
the range field through the end, after verifying the target PC, CIE
reference and object PC relocation separately. No LSDA. Caller 0x3c42130
passes output at rsp+0xb0, input at rsp+0x130 and id in rdx at 0x3c42384.
It compares the returned word with 0x1a2 and copies 16 bytes from output+8
to the receiving record on success. See census.json for raw bytes and FDEs.

The input holds a context pointer and 16 bytes copied from +8 before the
division. The high product with 0x346dc5d63886594b shifted by 11 yields
id / 10000. A quotient mismatch at context+0x50 or a remainder outside
the count at +0x10 takes the same failure path. The row pointer comes from
+8, stride 32. Byte +0x1d must be below seven. The indirect call at
0x3c426e4 receives the decimal copy, mode 2 and six minus that byte.

A returned 0x1a2 with a nonzero qword produces 0x1a2, id and value at
+0, +8 and +16. Zero or a scaler error produces tag 0xad. No other bytes
are asserted on error. In particular r14 holds the id on success but can
hold a payload word from the stack on error. The two calls to 0x3d57b80
consume the unused error object on success or the original error on failure.

## Implementation and comparison

price.rs reuses the repository's MIT Batch 5 metadata and error layout
models. The id check precedes indexing. Passing the decimal by value into
parse preserves the local copy. A private record function lets the compiler
omit the unused result-pointer return. With the same source and overflow
checks enabled, jump threading threshold 6 gives 545 bytes, while 0 gives
the 542-byte function with the shared id/tag stores at 0x3c42850.
The nonmatching object body and relocations are retained in census.json.

bodies.bin is the complete rustc STT_FUNC. Of 542 bytes, 516 agree raw.
All 514 outside the seven four-byte RELA fields agree. Each displacement
is checked against a decoded operand using S + A - P with A = -4.
All 542 agree after placement. The offsets and targets are

| Offset | Relocation | Bound target |
| --- | --- | --- |
| 0x86 | GOTPCREL | 0x64e6468 → 0x421e9d0 |
| 0xb4, 0x129 | PLT32 | 0x3d57b80 |
| 0x207 | PC32 | 0x64768a8, l1/src/perp_meta.rs line 163 column 38 |
| 0x20d | GOTPCREL | 0x64df830 → 0x1680c10 |
| 0x214 | PC32 | 0x6478258, l1/src/perp_meta.rs line 287 column 28 |
| 0x21a | GOTPCREL | 0x64df848 → 0x1681e40 |

verify.py checks the dynamic RELATIVE entries and both location objects.
Only this FDE qualifies among 30 equal-size .text FDEs. Flipping one bit
at every byte in turn and shifting each destination by one all fail.

## Inferences and limits

The model treats the two panics as failed Option unwrap and checked u8
subtraction, and the direct calls as error destruction. The compiled
comparison leaves the scaler external. Tests link a separate half-even
model and use all 150 saved w5 samples from l1-shared-amount-wrappers-115,
regenerating each size vector from its original seed. Other controls cover
invalid market, unsigned overflow, scale endpoints, ties, negative and
zero prices and the maximum accepted amount. These tests do not reproduce
the callee body. Panic locations are assigned from target data, not emitted
identically by the Rust compiler. The error variants, metadata fields and
source names beyond the observed accesses remain inferred. No helper,
vtable, caller or whole-ELF credit. Next resolve the error destructor
dispatch for the scaler's rejected tag at 0x3d57b80.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Locations `l1/src/perp_meta.rs:163:38` (asset lookup unwrap) and `287:28` (6 - sz_decimals)
in 0x3c42660; the harness had that code in `price.rs` (fn digits). It is now in `l1/src/perp_meta.rs` (a `[path]` module,
`info` and `digits` placed on those lines and columns by padding) and `replay.sh` passes `--remap-path-prefix PACKET/l1=l1`.
The Location constants now come from that module codegen unit, so the relocation symbols are global `anon.*` names
instead of local `.data.rel.ro..Lanon.*` sections; `verify.py` checks for `anon`, which both forms contain.
bodies.bin is unchanged; census.json changed only in those symbol names. The built object lists both Locations as
node 115 has them, and `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
