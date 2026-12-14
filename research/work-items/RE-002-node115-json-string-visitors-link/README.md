# RE-002 · JSON string visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover four 352-byte deserialize_string instances using the
[Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/) compiler
objects. Preserve the [Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/)
source interval at 0x1e41b20, its matching Wave 20 B slice and the
[Zforks Wave 2](../RE-002-node115-zforks-wave2-byte-matches/) inputs
at 0x1596700, 0x3fd60a0 and 0x525ffc0. Verify the original raw bodies
and relocation geometry. Preserve alternate symbols in the
[comparison](linked-comparison.json).

## External evidence

Exclude all four intervals before placement. The 35 witness functions
receive no new credit.

* Check the complete [map reader](../RE-002-node115-json-map-reader-link/)
and extract the allocation, allocation error, copy, arithmetic panic
and string parser slots. Confirm the string parser independently
against the [reserve packet](../RE-002-node115-serde-json-reserve-link/).
* Validate the nearest preceding 775-byte lookahead within 0x110000
bytes against its entire compiled layout, including its duplicate
integer references, string parser, invalid_type, peek_error and
fix_position. Require exactly one 355-byte map lookahead between that
function and the measured start calling the same peek_error. Its full
compiler comparison identifies the read.rs location at line 570
column 9. The public source has line 597 column 9.
* Verify the rebuilt Expected table and its 25-byte formatter against
the literal `a string` in the serde_core object. Select the sole table
within 8 KiB of read.rs that shares a formatter with a separate table
referenced by 105-byte invalid-type functions. Check both their data
references and diagnostic text. Keep the alternative local tables.
* With all addresses fixed, reproduce the two prior
[peer trials](../RE-002-i3929-zforks-vendor-peer-relocations/),
their rejection differences, the two partials and their twelve
previously accepted GOT placements.

## Results

Compiler inputs agree on 1,236 bytes. Prior placements raise the
comparison to 1,284 bytes. After 12 PLT32, 8 PC32 and 24 GOTPCREL
fields all **1,408 bytes** agree without masks. All CIE and FDE checks
pass. None has an LSDA. A one-byte shift fails for each start.
Flipping a bit at each source byte fails comparison or invalidates an
operand. Changing every address in turn by eight gives 46 differing
bytes in 44 tests. All 380 alternate bindings fail with 1,088 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached Wave 20 B
dependencies.

```sh
set -e
p=research/work-items/RE-002-node115-json-string-visitors-link
export CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares two retained object directories.
Neither node nor probe was executed. Exact original crate revision,
type identity beyond the formatter, remaining code, data and whole-ELF
equivalence stay open.
