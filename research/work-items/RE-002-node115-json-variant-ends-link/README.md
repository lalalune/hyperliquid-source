# RE-002 · JSON struct variant endings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Link the nine 631-byte and eight 169-byte `SerializeStructVariant::end`
functions in the [Wave 20 JSON B census](../RE-005-node115-wave20-serde-json-b-census/).
Pin the original lock, windows and compiler slices. All seventeen previous
IDs and complete function boundaries are preserved. Each body has five
matching compiler copies in the Rust 1.95.0 ThinLTO build. Check equal
relocation roles, including the two panic paths, across those copies.
Use codegen unit 05 for the comparison. serde_json 1.0.154 is sufficient
to reproduce these functions. Patch revision and caller type identity
remain undetermined.

## Evidence outside measured intervals

[windows.json](windows.json) gives the full set omitted during placement.
[linked-comparison.json](linked-comparison.json) retains the inputs,
54 observations from 38 external functions, selected data, comparison
results and controls. No external function receives new byte credit.

* Match the Rust addition and subtraction overflow functions by their
  complete libcore bodies and messages. Their common panic_fmt destination
  uniquely identifies the 18-byte core panic helper and its GOT slot.
  Resolve memcpy using the unique dynamic GLOB_DAT slot.
* Validate all 34 reserve copies against the
  [collection packet](../RE-002-node115-sort-reverse-link/).
  Use the flanking direct calls in the candidate scan only if both are
  within 2 MiB and agree. Independently decode both from the enclosing
  FDE starts. Four reserve copies serve the 17 functions.
* For every entry find the preceding external serialize_field reference
  to `serde_json/src/ser.rs` line 747, column 42 within 8 KiB. Verify
  the two RIP-relative LEAs, the 40-byte unreachable message, its length
  and the core panic call. The adjacent 24-byte record specifies line
  768, column 42 for the variant end. This selects one of 13 such
  Locations and one of 151 identical message copies. For the longer
  functions, select the preceding PrettyFormatter end_object Location
  at line 2032, column 9 within 4 KiB of that descriptor.
  The locality rules are tested hypotheses specific to this image.

## Results

The raw comparison improves from 6,446 matching bytes to **7,031 of
7,031** with 70 PLT32, 43 PC32 and 44 GOTPCREL operands placed and no
masks. All 17 CIEs and unwind instruction programs agree separately.
None has an LSDA. Shifting each start by one byte fails. Moving each
operand by eight bytes individually yields 163 differing bytes across
157 tests. All 10,741 alternate bindings fail, totaling 38,613 differing
bytes. A one-bit change at any compiler offset is rejected or differs.

## Offline replay

Use the existing Wave 20 lock and cached crates, Rust 1.95.0, Python 3.14
and Capstone 5.0.7. From the repository root run

```sh
set -e
p=research/work-items/RE-002-node115-json-variant-ends-link
out=$(mktemp -d)
for n in 1 2; do
    CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out/$n"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two clean builds. Neither the
captured binary nor probe was run. Other methods, dependency data and
whole-ELF identity remain open.
