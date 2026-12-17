# RE-002 · JSON struct fields and object terminator

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Replay 198 SerializeStruct::serialize_field methods and a
PrettyFormatter::end_object method. All [windows](windows.json)
retain their [Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
IDs. Check the 199 earlier compiler slices and relocation layouts.
Strip only the LLVM suffix when relating the compiler names to
the census. Keep the full names and equivalent compiler shapes.
The 28 selected sections describe a synthetic harness. Its field
literals supply widths only. This measures code. It does not
establish the original key contents, concrete payload types,
schema, data layout or generic symbol assignment from source.

## Disjoint evidence

Recheck the six [string writers](../RE-002-node115-json-string-writers-link/)
and four [key writers](../RE-002-node115-json-compound-writers-link/)
against the target. Verify the separate panic sequences at
0x2ebb830 and 0x4777cc0. Verify all measured starts by 76 other
callers. No helper or data witness receives additional credit.

* For each 201-byte body use the nearest verified key writer.
  Its reserve call and panic sequence constrain the message,
  adjacent ser.rs line 664 location and panic slot. Verify
  the line and message against the compiler sections. The
  [Error::syntax helper](../RE-002-node115-serde-json-helper-link/)
  at 0x5c54800 has one relative relocation slot.
* For the 298-byte terminator, caller 0x5adf1e0 supplies two
  direct reserve calls and an overflow location. Verify the
  preceding line 2032 record against the compiler section.
  Reuse the [external slot evidence](../RE-002-node115-thinlto-external-slots-link/)
  for memcpy and subtraction overflow.
* Enumerate 62,444 separate FDEs of 192 to 2,048 bytes for direct
  calls or jumps to the reserve methods. Keep 8,877 direct
  candidates and 27 adapters of 204 or 219 bytes reaching a
  direct candidate. Among the selected payloads, 193 have a
  direct edge and five take the extra step.
* Check independent RIP-relative LEAs followed by an edx or ecx
  length immediate, allowing one intervening move or LEA in
  the forms checked in the [replay](rebuild.py). Keep 6,873
  address and width pairs from .rodata with ASCII alphanumeric
  or underscore contents, across 27 compiler widths. The
  [comparison](linked-comparison.json) retains the first
  disjoint FDE, LEA offset and length instruction offset for
  each pair, in sorted literal pool order.

## Whole-body selection

Freeze both pools and all other fields before reading any
measured code. Each serializer combines every key of its width
with every payload of its reserve family. Check that all
four-byte operands are disjoint. For key index i and payload
index j, let A[i] be the full-body mismatch count when j is
zero, and B[j] the full-body mismatch count when i is zero.
Each substitution changes a separate field. Therefore the
complete mismatch count is A[i] + B[j] − A[0].

The bytes of `literal_scores_hex` and `payload_scores_hex`
give A and B in order. `differences` retains the full Cartesian
histogram. Require exactly one zero and verify the selected
linked bytes directly. For each method also compare every cell
of three small products by full-body brute force. Test one
survivor, none after a single byte flip and two after repeating
the winning key. Reject both failure shapes. All 5,940 cell
comparisons agree.

The 198 winners use 178 distinct key addresses and 181 distinct
payload addresses. The 205,846,813 losing pairs give
1,281,936,932 differences. These are whole-body selections.
The object terminator has a single predicted placement.

## Results and controls

Compiler bodies match on 34,160 bytes. Applying 597 PLT32,
595 PC32 and 398 GOTPCREL fields gives **40,096 of 40,096**
with no masks. All CIE and FDE checks pass. No LSDA is
attached. Shifting each field by eight gives 1,639 differences.
The 221,716 alternate single bindings fail with 777,391
differences. Every shifted start and single-byte compiler
perturbation fails comparison or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-struct-fields-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
