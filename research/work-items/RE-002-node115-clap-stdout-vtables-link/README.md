# RE-002 · clap stdout and formatting vtables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct [five complete FDEs](windows.json) from the
[locked clap build](../RE-002-node115-clap-usage-link/README.md).
The existing 142-byte write_fmt and 419-byte flush_buf functions
have 481 matching [compiler bytes](source-code.bin). Three new
19-byte rust-core adapters have 33. The [linked sections](linked-code.bin)
match all 618 bytes unmasked.

## Independent evidence

* Identify the three adapters by vtable back pointers. Verify
  the full 48-byte compiler records, each with three other method
  pointers. Six String vtables share one adapter. Five are within
  the local source census. Only one drop lies directly between the
  same unit's sections 85 and 90. Two other vtables each have
  distinct write_str and write_char methods.
* Identify the 142-byte write_fmt specialization by its two adjacent
  compiler sections. Require the full body and field vector to equal
  the default adapter's. Two independently placed vtables bracket
  the correct one of 13 identical Locations. Two repeated messages
  form one unique adjacent pair. The second message also resolves
  the error record following the second table.
* In flush_buf, reconstruct four jump table entries from the compiler
  addends and the FDE base. Match StdoutLock write and BufGuard drop
  to unique std sections and verify their sole GOT slots. One sysroot
  Location is unique. A disjoint reference in BufGuard drop selects
  one of 14 copies of the other. These helpers receive no credit.
  Fifteen remaining fields use 311 disjoint sites in 116 FDEs.

## Verification

[Replay](rebuild.py) applies 12 GOTPCREL, ten PC32 and five PLT32
fields before reading the measured code. Perturbing each by eight
fails in 29 bytes combined. All 139 alternative bindings fail in
309 bytes combined. All five shifts fail. The [report](linked-comparison.json)
preserves the controls and unwind profiles including 80 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-stdout-vtables-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Both offline builds reproduced the hashes. The registry collision
check permits identical reintegration. The two existing identities
and hashes agree with f67be43f5. The three new intervals were free.
Overlapping IDs, shifted starts and changed hashes failed. Separate
checks verified all fields, disjointness and hashes. All six Wave 5
tests passed. No captured executable was run.

## Wave 18 verification

The original census replay reported that `node115-cu-w18-1657e50` at
`0x1657e50..0x1657ede` overlapped an occupied window. It already
excluded its own registry row, but the scan of sibling JSON files
counted this row's newly linked comparison as another owner. The scan
now applies the existing `own_placements` check to that comparison.
It requires a pinned report digest, the same file, ID, endpoints and
source body hash. Other claims still block registration. Recheck with
`python3 -B -m pytest -q tests/test_chrono_uint_wave18_census_115.py tests/test_rmp_serde_any_inner_census_115.py`.
