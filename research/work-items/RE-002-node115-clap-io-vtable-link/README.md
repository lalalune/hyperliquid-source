# RE-002 · Vec writer dispatch in clap

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct [two new rust-std FDEs](windows.json) from the
[locked clap build](../RE-002-node115-clap-usage-link/README.md).
All six [compiler bytes](source-code.bin) match directly.
The two bodies contain no relocations.

## Independent placement

The [report](linked-comparison.json) lists 15 candidate names
for the first body and 32 for the second. These three-byte
sequences alone are inadequate to identify a method.

* Require 11 matching compiler sections with complete FDE bounds
  ending at the parser method at 0x162c890. This predicts
  is_write_vectored at 0x162c680 and flush at 0x162c7a0.
* Find the unique writer table using only write, write_vectored,
  write_all and write_all_vectored. Its base is 0x6405d78. Require
  all 80 compiler bytes, including size and alignment. Predict the
  drop by adjacent compiler sections and the write_fmt target by
  its unique placement.
* Apply all eight object pointer relocations independently. Compare
  against all eight target RELATIVE entries and every byte of the
  relocated vtable. The compiler names and target pointers at
  offsets 40 and 48 agree with the code placement. No table bytes
  or other methods count toward the six-byte total.

## Verification

[Replay](rebuild.py) rejects all 28 pairwise pointer exchanges
in 132 bytes combined. Exchanging the two measured roles costs
four table bytes. Substituting the other method costs two code
bytes in each direction. Both one-byte shifts fail. Per-field
code controls are empty because neither method has operands to
relocate. The [output](linked-code.bin) retains the raw forms.

```sh
p=research/work-items/RE-002-node115-clap-io-vtable-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Both offline builds reproduced the hashes. The collision check
allows identical reintegration. Both starts were absent in
f67be43f5. Shifted starts, conflicting IDs and changed hashes
failed. Separately packing ten 64-bit words reproduced the table
hash and all exchange counts. All six Wave 5 tests passed.
No captured executable was run.
