# RE-002 · JSON Result cleanup variants

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
and [Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
harnesses supply 23 more Rust core::ptr::drop_in_place matches.
Credit only the compiler methods within the [listed FDEs](windows.json).
The probe types in the symbol names describe possible layouts. Thirteen
FDEs have two compiler candidates in the six measured codegen units.
The original successful Result types remain unidentified.

| Measured FDEs | Nested cleanup | Number |
| --- | --- | ---: |
| 0x1d92d90 through 0x1da4ba0 | serde_json::error::ErrorCode | 11 |
| 0x3f1ad10 through 0x3f30040 | std::io::Error | 9 |
| 0x525b6b0 through 0x525bdd0 | serde_json::error::ErrorCode | 3 |

## Independent placement

Exclude all 23 intervals from placement. Use the
[external slots](../RE-002-node115-thinlto-external-slots-link/)
and link two Wave 13 nested destructors against every disjoint FDE
with the correct size. Section 417 of unit 00 matches 77 complete
206-byte I/O destructors. Section 1374 of unit 02 matches six complete
242-byte ErrorCode destructors. Use the compiler's direct callee name
to choose the family, then the nearest full match within that family.
Reject ties and retain every runner-up. This depends on locality in
the observed layout. The three selected external FDEs, 0x1daeb80,
0x3f38b20 and 0x525c020, receive no additional credit.

## Results

Compiler bytes agree on 2,168 of 2,561 bytes. Resolving 46 PLT32
and 60 GOTPCREL fields gives **2,561 of 2,561** without masks.
All 23 CIE and FDE checks pass, as do 300 bytes of exception tables.
Each shifted start and every single source byte perturbation fails
the comparison or invalidates a field. Shifting each binding by
eight produces 107 mismatches in 106 trials. The 3,818 alternate
bindings all fail with 14,718 byte differences. See the
[comparison](linked-comparison.json) for the per-field results.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0 with both locks cached.

```sh
set -e
p=research/work-items/RE-002-node115-json-result-cleanups-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects" --sj "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two pairs of retained compiler
objects. Neither probe nor node was run. Other cleanup forms, data
placement and whole-ELF equivalence remain open.
