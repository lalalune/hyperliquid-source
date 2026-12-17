# RE-002 · Wave 20 A map-entry writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild the 24 remaining SerializeMap::serialize_entry methods
from [Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/).
The [windows](windows.json) retain all A IDs. Verify each
previous compiler slice and relocation geometry. Strip only the
LLVM suffix for the census lookup. Keep the original compiler
names and equivalent shapes in both codegen units. The seven
selected sections do not establish concrete payload types.

## Disjoint evidence

* Verify all measured starts using 17 other callers. Recheck
  six [string writers](../RE-002-node115-json-string-writers-link/),
  four [key writers](../RE-002-node115-json-compound-writers-link/)
  and the 708-byte [vector writer](../RE-002-node115-json-vec-string-link/).
  Use the unique applicable string or vector writer within
  256 KiB and key writer within one MiB. Their direct calls
  identify the reserve procedure.
* Verify the message, panic slot and line 641 of ser.rs using
  the key writers and disjoint functions at 0x2ebb830,
  0x4777cc0 and 0x1742e90. The latter reaches the same reserve
  procedure nine times as the vector writer reaches six times.
  Match the compiler message and position records, including
  line 664 immediately after line 641.
* Scan 62,622 other FDEs of 192 to 2,048 bytes for direct
  calls or jumps to the reserve methods. Keep 9,095
  candidates grouped by reserve procedure. Freeze the pools
  and bindings before reading any measured code. Repeated
  references to the same writer use one address.

## Whole-body selection and controls

The 256-byte method and both 196-byte methods have fixed
placements. The other 21 select a unique payload by comparing
each fully linked body. The [comparison](linked-comparison.json)
retains one byte per trial in `mismatches_hex`, giving the
number of unequal bytes in sorted candidate order. The
39,098 losing trials give 134,178 differences. No helper or
payload receives additional credit.

Compiler bodies agree on 7,257 bytes. Applying 126 PLT32,
48 PC32 and 24 GOTPCREL fields gives **7,980 of 7,980**
with no masks. All CIE and FDE checks pass. No LSDA is
attached. Shifting each binding by eight gives 206
differences. The 3,564 alternate single bindings fail with
12,690 differences. Every shifted start and single-byte
compiler perturbation fails comparison or invalidates
a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 A harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-access-writers-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 A compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
