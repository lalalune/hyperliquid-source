# RE-002 · JSON Value cleanup methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Identify ten previously unregistered FDEs using core::ptr::drop_in_place
instantiations from [Wave 5](../RE-002-node115-thinlto-wave5-census/)
w5_serde_http. Each new [window](windows.json) is tagged `rust-core`.
The names are compiler candidates. Equal machine code leaves open
other types sharing these representations and cleanup paths.

| Probe type | Length | FDE starts |
| --- | ---: | --- |
| Vec of serde_json::Value | 192 | 0x1539440, 0x158ba40, 0x1704900, 0x171ad50, 0x1db2f20, 0x230f5f0, 0x26b3740 |
| Result of Value or Error | 93 | 0x1d92770, 0x525b5b0 |
| serde_json::error::ErrorCode | 242 | 0x525c020 |

## External evidence

Before placement exclude the ten measured intervals and both recursive
Value deserializers at 0x1d786d0 and 0x525aa20. The
[comparison](linked-comparison.json) retains 16 external witnesses.
No witness receives new credit.

* At 0x157d160, 0x1700f00 and 0x26fc990, check repeated calls to the
  same element cleanup, plus the direct vector cleanup call. The local
  417- or 529-byte wrappers also call the element cleanup twice. For
  each measured vector only one element cleanup or wrapper is within
  32 KiB. Select that family's element cleanup. Three more callers
  supply direct edges into the vectors. At 0x22fd3d0 a sibling 289-byte
  method also calls the predicted element cleanup twice. For 0x1db2f20
  only the nearby wrapper is used. This placement depends on local
  ordering observed in this binary.
* The first Result pair follows the 0x26fc990 reader into one local
  Value destructor and two error methods that share a cleanup. The
  other pair follows 0x5264220. Check its repeated calls to the Value
  and ErrorCode destructors. Each measured Result is within 128 KiB
  of both members of just one pair.
* Use the [external bindings](../RE-002-node115-thinlto-external-slots-link/)
  for deallocation, cleanup panic and unwind resume. Resolve the two
  direct element calls or the direct error and tail Value references
  separately for each monomorphization.

## Results

The compiler inputs agree on 1,558 bytes. After resolving 28 PLT32
and 29 GOTPCREL fields, all **1,772 bytes** agree without masks.
All ten linked CIE and FDE comparisons pass along with 236 bytes of
exception tables. A one-byte start shift fails for each body.
Flipping a bit at each input byte fails comparison or invalidates an
operand. Moving each target by eight gives 59 differences in 57 tests.
All 225 alternate bindings fail with 783 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the OpenSSL headers
from the [external slots recipe](../RE-002-node115-thinlto-external-slots-link/).

```sh
set -e
p=research/work-items/RE-002-node115-json-value-cleanups-link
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
