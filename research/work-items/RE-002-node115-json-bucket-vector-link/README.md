# RE-002 · Bucket vector and Value cleanup families

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Link 14 new `rust-core` methods using the
[Wave 2](../RE-002-node115-thinlto-wave2-census/) w2b and
[Wave 3](../RE-002-node115-thinlto-wave3-census/) w3_alloy25
probes. Both emit the 203-byte Vec of indexmap::Bucket cleanup
for String and JSON Value probes. The latter also supplies the
529-byte Value cleanup.

| Bucket vector, 203 B | Enclosing method, 529 B |
| --- | --- |
| 0x148a300 | 0x148a610 |
| 0x150c250 | 0x150c770 |
| 0x154ec90 | |
| 0x1569970 | 0x156a2d0 |
| 0x1588ed0 | 0x158ab60 |
| 0x15a8f20 | 0x15abad0 |
| 0x15d95d0 | 0x15dda60 |
| 0x5bcef40 | |

The [compiler symbols](windows.json) are candidates. The final vector
uses a different element cleanup. This supports a common compiled
layout with distinct possible Rust types. Original element types and
higher-level ownership remain open.

## Independent placement

Exclude all 14 intervals together. Three disjoint 315-byte callers
at 0x154eac0, 0x15ae0a0 and 0x5bcee00 have direct calls at offsets
123, 235 and 268. The second call reaches a measured vector. The last
reaches a 40-byte cleanup that tail-calls the first target. The first
two callers agree on the same 537-byte element and 40-byte pair
cleanup. In the third, the element is 169 bytes. Each measured start
is within 1 MiB of just one of the two families of vector targets.

The 537-byte method calls its pair cleanup and shares two overflow
references with both 315-byte callers. Check both Locations against
hashbrown 0.15.2 src/raw/mod.rs, at line 2489 column 9 and line 169
column 43. For each enclosing method exactly one measured vector lies
in the preceding 20 KiB. The six selected vector addresses are all
distinct. These choices rely on local layout. Other bindings use the
[external slots](../RE-002-node115-thinlto-external-slots-link/).
All seven external witnesses remain uncredited.

## Results

4,212 bytes agree before placement. Resolve 60 PLT32, 80 GOTPCREL
and 12 PC32 fields to match **4,798 of 4,798 bytes** without masks.
All 14 CIE and FDE comparisons and 592 exception table bytes agree.
Each shifted start and every source byte perturbation fails comparison
or invalidates a field. Moving each destination by eight gives 153
differences in 152 trials. All 916 alternate bindings fail with 2,766
byte differences. See the [comparison](linked-comparison.json).

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the OpenSSL headers
from the [external slots recipe](../RE-002-node115-thinlto-external-slots-link/).

```sh
set -e
p=research/work-items/RE-002-node115-json-bucket-vector-link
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
