# RE-002 · clap single-value parser pair

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct the [two registered 488-byte add_single_val_to_arg methods](windows.json)
from the [locked clap build](../RE-002-node115-clap-usage-link/README.md).
The same [compiler bytes](source-code.bin) match 890 of 976 bytes
before linking. All 976 [linked bytes](linked-code.bin) match unmasked.

## Independent placement

* Require an uninterrupted run of seven aligned parser FDEs.
  The last two compiler bodies are identical. Predict their roles
  by local compiler section order. Exclude both outer add_val_to_arg
  functions from the witness index. The original hash-suffixed
  identities remain inferred.
* Both needs_more_vals callees have the same compiler body and
  relocation vector. Neither supplies a call operand. A disjoint
  parse_opt at 0x163a070 names one with a direct call at offset
  694. That leaves one compatible placement for the other.
  Keep parse_opt outside coverage as an independent witness.
* Both methods use the unique parser.rs Location at line 1892
  column 26. Four calls use a unique GOT slot. The remaining 14
  fields use 781 disjoint sites in 146 FDEs. The
  [report](linked-comparison.json) retains the alternatives,
  witnesses and unwind profiles including 48 LSDA bytes.

## Verification

[Replay](rebuild.py) applies 16 GOTPCREL, four PLT32 and two PC32
fields before reading either measured method. Perturbing each by
eight fails in 23 bytes combined. Both one-byte shifts and all
46 alternative placements fail. The alternatives differ in 73
bytes combined.

```sh
p=research/work-items/RE-002-node115-clap-single-value-pair-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Both offline builds reproduced the hashes. Separate checks verified
the registry identities against a1b5a7fa6, source and target hashes,
all fields and disjointness. Six Wave 5 tests passed. No captured
executable was run.
