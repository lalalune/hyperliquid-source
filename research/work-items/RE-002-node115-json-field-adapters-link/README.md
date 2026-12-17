# RE-002 · JSON field adapters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Replay 330 SerializeStruct::serialize_field bodies with separate
key references. The [windows](windows.json) retain their
[Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/) IDs.
Check the previous 330 compiler slices and relocation layouts.
Strip only LLVM suffixes for the census lookup. Keep the full
compiler names and all equivalent shapes. The 35 sections
describe synthetic keys of different widths. Key contents,
data layout and actual payload types remain unproven.

## Disjoint evidence

Recheck the six [string writers](../RE-002-node115-json-string-writers-link/)
and four [key writers](../RE-002-node115-json-compound-writers-link/)
against the target. Verify all measured starts using 145
separate callers. Authenticate the 121-byte
[Error::syntax helper](../RE-002-node115-serde-json-helper-link/)
at 0x5c54800 and require a unique relative relocation slot.

* Check 82,971 other FDEs of 128 to 4,096 bytes. Require
  direct calls or jumps to a verified writer and its reserve
  function. Of 3,186 FDEs reaching a writer, 3,180 pass
  both conditions.
* Use a disjoint RIP-relative LEA followed by a mov of the
  compiler key length into edx or ecx, allowing one intervening
  move or LEA. Check instruction boundaries and restrict the
  pool to alphanumeric or underscore bytes in .rodata.
  Keep the first disjoint FDE and the two instruction offsets
  for each pair of address and width.
* The initial search accepted REX prefixes 0x48 and 0x4c
  for the intervening instruction. This gave 7,168 pairs
  and 313 full matches. Nine other adapters missed by one
  byte and eight by two. Extending that check to 0x48 through
  0x4f adds 23 pairs, including references using 0x49 for
  moves into extended registers. Retain both stages in
  `initial_differences` and `differences`. Each of the
  35 pools puts the initial sorted addresses first and
  appends new addresses in sorted order. No caller, payload
  or data witness receives extra credit.

## Whole-body selection

Freeze both pools and the syntax slot before reading measured
code. For a key i and payload j, A[i] counts unequal bytes of
the full linked candidate with payload zero, B[j] those with
key zero. Zero denotes the first pool index. The replay
requires nonoverlapping four-byte fields. Therefore A[i] +
B[j] − A[0] counts all differences in the full candidate.
The [comparison](linked-comparison.json) retains A and B in
`literal_scores_hex` and `payload_scores_hex` as one byte per
entry. Require one zero per product and recheck the selected
raw body. In bounded products test one winner, none after
flipping a byte and two after repeating the winner. Reject
both failure shapes. All 9,900 brute-force checks agree.

The 330 selected pairs use 288 distinct key addresses and
294 payloads. The 333,667,530 losing pairs give 2,168,257,198
differences. These are whole-body selections.

## Results and controls

Compiler bodies agree on 14,417 bytes. Resolving 330 PLT32,
330 PC32 and 330 GOTPCREL fields gives **18,150 of 18,150**
with no masks. All CIE and FDE checks pass. None has an LSDA.
Shifting each field by eight gives 994 differences. All
191,400 alternate single bindings fail with 615,458 differences.
Every shifted start and single-byte compiler perturbation
fails comparison or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-field-adapters-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
