# RE-002 · Option deserialization from JSON probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild 18 Option::deserialize specializations from the
[Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/) probe.
The [windows](windows.json) retain all eleven B IDs and seven earlier
[Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/) IDs.
Verify all 25 prior compiler bodies and field geometries. Three
codegen sections provide the 336-, 350- and 365-byte forms. Retain
the equivalent shapes in their compiler unit. The probe types do
not determine the actual payload type.

## Disjoint placement

Recheck the 71-byte error and 102-byte peek_error methods from the
[reader error comparison](../RE-002-node115-json-reader-error-copies-link/).
The [comparison](linked-comparison.json) verifies 17 disjoint
callers for the 18 measured starts. Four additional neighbors
supply an error call, read.rs line 570 column 9 location and
overflow panic slot. Each start has exactly one such neighbor
within 64 KiB. Check the panic slot and error construction path
in all corresponding peek_error records. Keep both alternatives
where two 102-byte helpers share a construction path.

| Neighbor | Error call offset | Location offset | Panic offset | Payload candidates |
| --- | ---: | ---: | ---: | ---: |
| 0x15d19d0 | 313 | 337 | 344 | 15 |
| 0x22a2ca0 | 222 | 242 | 249 | 749 |
| 0x4518390 | 222 | 242 | 249 | 711 |
| 0x4d445a0 | 250 | 277 | 284 | 30 |

Enumerate 37,335 separate FDEs between 400 and 2,048 bytes.
Require calls to a matching peek_error and the overflow slot
at decoded instruction boundaries. Link each candidate for the
applicable starts before reading any measured code. Three fields
per start are predicted from neighbors. The fourth field uses
whole-body selection. Each byte of `mismatches_hex` gives the
mismatch count for the corresponding candidate in the sorted pool.
The 10,330 losing candidates give 33,069 differences.
The search is bounded. No witness receives additional credit.

## Results and controls

Compiler bodies agree on 6,012 bytes. Resolving 36 PLT32, 18 PC32
and 18 GOTPCREL fields yields **6,291 of 6,291** with no masks.
All CIE and FDE comparisons pass. The methods have no attached LSDA.
Moving each binding by eight gives 74 differences. All 810
alternative single bindings fail with 2,959 differences. Each
shifted start and single-byte compiler perturbation fails comparison
or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-option-visitors-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Other methods, helper bodies,
data placement and whole-ELF equivalence remain open.
