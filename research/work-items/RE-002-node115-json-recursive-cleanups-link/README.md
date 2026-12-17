# RE-002 · Recursive element and slice cleanups

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Use [Wave 3](../RE-002-node115-thinlto-wave3-census/) w3_revm41,
codegen unit 11, sections 110 and 126. These are core::ptr::drop_in_place
specializations for serde_json Value and a slice thereof. Claim the
seven [linked windows](windows.json) as rust-core. Direct cleanup
references differ between specializations. The specific element types
in the target remain unknown.

| Measured method | Bytes | Element | Nested wrapper |
| --- | ---: | --- | --- |
| 0x154f330 | 273 | 0x1538720 | 0x154eac0 |
| 0x171a0b0 | 273 | 0x171a0b0 | 0x1717e60 |
| 0x2309610 | 273 | 0x2309610 | 0x22f96e0 |
| 0x3d8e3c0 | 273 | 0x3d8e3c0 | 0x3d81c40 |
| 0x3d908b0 | 411 | 0x3d8e3c0 | 0x3d81c40 |
| 0x4e50b60 | 273 | 0x5b1ca90 | 0x4e4e020 |
| 0x5951ca0 | 273 | 0x5b1ca90 | 0x5959ee0 |

## Independent placement

Exclude all seven measured intervals together. Use the
[external slots](../RE-002-node115-thinlto-external-slots-link/)
for deallocation, cleanup panic and unwind resume. Check 27 disjoint
FDEs before comparing any of the measured bodies.

* Two calls from 0x1553a90 and a 40-byte pair's tail transfer reach
  0x154f330. Its only preceding 315-byte wrapper within 4 KiB reaches
  a 537-byte element and another 40-byte pair with reciprocal calls.
  This choice relies on the local ordering.
* Each 308-byte wrapper reaches a 650-byte method and a 194-byte
  adapter. The former calls the adapter three times and a 192-byte
  vector whose two element calls agree. The adapter supplies a
  411-byte slice method. At 0x171a7d0 this disjoint sibling calls
  the wrapper once and the element three times. Transfer that
  relationship to the parallel family at 0x3d908b0.
* At 0x22f96e0 a call and a tail transfer name the same 284-byte
  helper. Its 192-byte vector and a 289-byte peer both call the
  same element twice. The peer shares another target with the helper.
* At 0x4e2f950 and 0x595f490 each caller names a measured method and
  a 205-byte wrapper. Both wrappers reach the same 212-byte method
  as the three 417-byte methods at 0x5b1ca90, 0x525be70 and 0x56329b0.
  Each of the latter calls 0x5b1ca90 twice. Use this common element
  for the two measured methods and check a second caller at 0x595f650.

## Results

The initial compiler inputs agree on 1,860 bytes. Resolving 29 PLT32
and 22 GOTPCREL fields gives **2,049 of 2,049** with no masks.
Each CIE and FDE agrees, as do 232 bytes of exception tables.
Every start shift and per-byte source perturbation fails comparison
or invalidates a field. Moving each binding by eight produces 53
differences in 51 tests. All 457 alternate bindings fail with
1,666 byte differences. See the [comparison](linked-comparison.json).

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the OpenSSL headers
from the [external slots recipe](../RE-002-node115-thinlto-external-slots-link/).

```sh
set -e
p=research/work-items/RE-002-node115-json-recursive-cleanups-link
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
