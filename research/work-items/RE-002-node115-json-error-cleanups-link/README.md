# RE-002 · JSON Error and Result cleanups

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Link 49 new Rust core::ptr::drop_in_place instantiations from the
[Wave 5](../RE-002-node115-thinlto-wave5-census/) w5_serde_http harness.
The [windows](windows.json) retain the compiler names as candidates.
The machine representation can be shared across multiple Rust types,
particularly for Result variants with different success payloads.

| Compiler candidate | Cleanup size | Copies |
| --- | ---: | ---: |
| serde_json::Error | 103 | 25 |
| Result with direct std::io::Error cleanup | 116 | 14 |
| Result with direct std::io::Error cleanup | 212 | 1 |
| Result with serde_json::ErrorCode cleanup | 78 | 3 |
| Result with serde_json::ErrorCode cleanup | 90 | 2 |
| Result with serde_json::ErrorCode cleanup | 96 | 2 |
| Result with serde_json::ErrorCode cleanup | 97 | 2 |

## Independent placement

Exclude all 49 measured intervals before searching the disjoint FDEs.
Use the [external slots](../RE-002-node115-thinlto-external-slots-link/)
for deallocation, panic on failed cleanup and unwind resume. The probe
supplies three complete nested destructors. Enumerate **all** full
linked matches for each using its exact FDE size.

| Nested destructor | Codegen unit | Section | Bytes | Matches |
| --- | ---: | ---: | ---: | ---: |
| std::io::Error | 00 | 192 | 206 | 77 |
| std::io::Error | 07 | 482 | 209 | 34 |
| serde_json::error::ErrorCode | 01 | 651 | 242 | 6 |

For an I/O error reference use both compiler forms together. Based on
the compiler symbol for each direct call, choose the nearest FDE of
the matching family. Reject ties. The [report](linked-comparison.json)
includes each runner-up and the exact candidate sets. The largest
distance to the selected method is 123,072 bytes. This inference
depends on local ordering. No nested destructor receives credit
here, including the equivalent 209-byte form at 0x1609960 whose
prior first-party assignment needs separate review.

## Results

The compiler bytes agree on 4,321 of 5,211 bytes. Resolving 98 PLT32
and 139 GOTPCREL fields gives **5,211 of 5,211** without masks.
Each CIE and FDE matches, as do 596 bytes of exception tables.
Within the six codegen units inspected, nine of the 103-byte bodies
each have two compiler candidates with the same Rust hash in separate
units. All 49 one-byte start shifts fail. Each source byte was
perturbed individually and failed comparison or invalidated a
relocation. Moving each binding eight bytes gives 249 differences
in 237 tests. All 11,466 alternate bindings fail with 43,299 byte
differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the OpenSSL headers
from the [external slots recipe](../RE-002-node115-thinlto-external-slots-link/).

```sh
set -e
p=research/work-items/RE-002-node115-json-error-cleanups-link
export OPENSSL_DIR="$PWD/work/w4/openssl59/usr" CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares previous compiler objects
and a separate clean build. Neither probe nor node was executed.
Other destructor implementations, remaining code, data placement
and whole-ELF equivalence stay open.
