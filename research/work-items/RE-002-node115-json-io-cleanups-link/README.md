# RE-002 · JSON Error cleanup with nested I/O drops

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover nine additional 103-byte core::ptr::drop_in_place copies
using the [sv1](../RE-002-node115-thinlto-std-vendor-census/) and
[w3_alloy25](../RE-002-node115-thinlto-wave3-census/) harnesses.
Both compiler candidates name serde_json::error::Error. Layout
equivalence alone leaves the original types open. Credit the nine
[windows](windows.json) to rust-core.

| CGU and section | FDE starts |
| --- | --- |
| sv1 08, 199 | 0x14c4de0, 0x15aba60, 0x23095a0, 0x42327b0, 0x4e50af0 |
| w3_alloy25 07, 344 | 0x158aaf0, 0x1704430, 0x174e350, 0x4f32d00 |

## Independent placement

Exclude the nine measured intervals from the search. Link section
341 of w3_alloy25 unit 07 and section 217 of sv1 unit 11 using the
[external bindings](../RE-002-node115-thinlto-external-slots-link/).
Require exact bytes for each nested std::io::Error cleanup. Across all
eligible FDEs there are 77 matching 206-byte methods and 34 matching
209-byte methods. Pool both forms. Each measured method calls the
unique nearest method in this combined pool. The maximum observed
distance is 1,792 bytes. This choice depends on local ordering.
Retain the runner-up and all alternate trials. Nested methods such
as 0x4e509c0 receive no new credit here.

## Results

The compiler inputs agree on 747 bytes. Resolving 18 PLT32 and 27
GOTPCREL fields gives **927 of 927 bytes** unmasked. Each linked
CIE and FDE agrees, as do 108 bytes of exception tables. Every
shifted start and individual source byte perturbation fails the
comparison or invalidates a field. Moving each binding eight bytes
produces 48 differences in 45 tests. All 1,998 alternatives fail
with 7,576 byte differences. The [comparison](linked-comparison.json)
retains the full compiler fields and per-reference outcomes.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the OpenSSL headers
from the [external slots recipe](../RE-002-node115-thinlto-external-slots-link/).

```sh
set -e
p=research/work-items/RE-002-node115-json-io-cleanups-link
export OPENSSL_DIR="$PWD/work/w4/openssl59/usr" CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares previous compiler objects
and a separate clean build. Neither probe nor node was executed.
External destructor implementations, remaining code, data placement
and whole-ELF equivalence stay open.
