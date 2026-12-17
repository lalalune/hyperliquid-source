# RE-004-i3913-b-bucket — UserFeeBucket owned writer

Issue #3913, fees-b. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2e0fbe83da214435193396931804cbf71e77480`. All ranges are half-open ELF VAs.
This packet addresses the 1,254-byte bracketed gap in
[the fees inventory](../RE-004-node115-fees-mapped-inventory/inventory.tsv).
The independently written type is in `src/node115-fees/bucket-codec`. Its
separate manifest keeps the probe allocator and pinned serializer dependencies
local to this codec. No change to the parent crate's dependency graph.

## Evidence

The .eh_frame FDE at `0x549a720..0x549ac06` tests six consecutive qwords
at offsets 0 through 40 for zero. It sums the nonzero predicates into edx
before selecting map or array by the byte at writer +27. For named fields
it writes 0xa1 then a single key byte into the vector at offsets 0/8/16
(capacity, pointer, length). The second stores at 0x549a7f4, 0x549a852,
0x549a8b0, 0x549a90e, 0x549a976 and 0x549a9cd give V, U, C, r, F and T.
Each value goes to 0x57cfd20. The short unsigned case there compares rdx
with 256 and tests the sign bit of dl for positive fixint versus uint8.

The already registered borrowed writer at `0x549b060..0x549b305` from
[wave 1](../RE-004-i3913-fees-rmp-serializers-wave1/README.md) independently
rebuilds from this same type. Its keys use PC32 references to .rodata at
0x929bf8, 0x929bf9, 0x929550, 0x928f85, 0x929bf5 and 0x929bf7 respectively.
The verifier checks both location and contents. All calls are direct.
Neither serializer has a vtable or GOT reference. No upper-range direct E8
caller was identified. The name and fee attribution are inferred from the
corresponding registered type, field order and helpers. Business meanings,
the historical crate graph and lower-range callers remain open.

## Implementation and comparison

Rust 1.95.0 (59807616e), edition 2021, release opt-level 3, overflow checks,
ThinLTO, tikv-jemallocator 0.6.0. The build driver exercises both writers and
sibling tier shapes to keep the RMP helpers out of line. Those shapes provide
code generation context only. A reduced driver with just a pair and quad as
siblings produced a 1,122-byte owned serializer and was rejected. No padding,
target placement or raw relocation credit. The explicit Cargo patches resolve
to existing vendored sources and the build uses empty Cargo homes.

| Body | Raw equal | Equal outside compiler relocations | New credit |
| --- | ---: | ---: | --- |
| owned Vec | 1,194/1,254 | 1,174/1,174 | one relocation-qualified FDE |
| borrowed Vec | 611/677 | 597/597 | none, existing control |

[source.hex](source.hex) holds unmodified post-ThinLTO STT_FUNC bodies in
table order. [records.json](records.json) preserves raw difference offsets,
source hashes and all field bindings. The owned body has 20 PLT32 fields
(map, array, six unsigned writes, twelve reserves). The control has 14 PLT32
and six PC32 fields. All are four bytes with addend -4. Only the owned
caller is registered in `research/byte-windows/fees-b-bucket.json`.
No same-shape twin was found among other equal-size upper .text FDEs.
No helpers are credited. The owned unsigned helper differs in size (926 vs
901 bytes), as do the borrowed string and unsigned helpers (1,261 vs 1,201
and 1,941 vs 405). Equal helper lengths alone carry no identity claim.

At the base revision the mapped inventory contained 66 candidate FDEs
(53,969 bytes) at or above 0x5490000. Comparing starts to registered fees
windows after this addition leaves 12 candidates without windows, including
the 1,103-byte sibling 0x549ac10. No upper fees extent-mismatch registration
was present. Bracketing is only a lead. This snapshot cannot establish
total_function_windows, component data closure or the identity gate.
Next check the six keys and helper specializations of 0x549ac10.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12 and binutils 2.42.
The ELF extraction functions are reused from RE-004-node115-fee-owned-vec-rmp-2.
The build verifies two fresh object sets. Default replay needs no compiler.
The [offline log](offline.log) includes the comparison, Rust tests for all
64 presence masks and unsigned widths, and six Python tests. Replay rejects
one changed bit at every byte position in both target bodies. Additional
controls redirect a call, redirect a key, substitute a key byte, corrupt
an inline immediate and change a source relocation placeholder.

```sh
p=research/work-items/RE-004-i3913-b-bucket
objdump -Mintel -d --start-address=0x549a720 --stop-address=0x549b305 artifacts/node/115/hl-node
python3 -B "$p/verify.py" --build
python3 -B "$p/verify.py"
CARGO_TARGET_DIR=work/test-bucket cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/bucket-codec/Cargo.toml
python3 -B -m unittest tests/test_fees_i3913_b_bucket_115.py
python3 tools/byte_window_overlaps.py
sha256sum -c "$p/MANIFEST.sha256"
```

New code is MIT. No captured executable was launched.
