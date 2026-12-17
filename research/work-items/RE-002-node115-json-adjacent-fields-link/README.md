# RE-002 · Field adapters with adjacent keys

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild 52 more 55-byte SerializeStruct::serialize_field methods.
The [windows](windows.json) retain their [Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
IDs. Check all earlier compiler slices and relocation geometries.
Strip only LLVM suffixes for the census lookup and retain the full
symbols and compiler aliases. Nineteen compiler sections supply
the different key widths.

## Disjoint evidence

Recheck six [string writers](../RE-002-node115-json-string-writers-link/),
four [key writers](../RE-002-node115-json-compound-writers-link/) and
two [stream writers](../RE-002-node115-json-string-adapters-link/).
Verify all 52 starts by 29 other callers. Check the unique
[syntax helper](../RE-002-node115-serde-json-helper-link/) slot
and the complete 121-byte extent at 0x5c54800.

* Scan 82,971 other FDEs of 128 to 4,096 bytes. Of 3,259
  transferring control to a verified writer, keep the 3,246
  also reaching its reserve or write_all helper. This includes
  66 stream writer cases.
* No separate direct key reference is required here. In the 29
  callers, a RIP-relative LEA and an edx or ecx length within
  four subsequent instructions give 217 possible string ends.
  Keep lengths 1 to 50 and alphanumeric or underscore content.
  Build a set of 47 distances including zero by summing the
  compiler widths of consecutive calls in each caller's
  sequence of measured adapter references.
* Add every distance to every end and test for valid identifier
  bytes at each of the 19 widths. This gives 75,926 address
  and width pairs. Keep the first end and distance per pair.
  These pools give 51 unique matches and a one-byte miss for
  the remaining adapter.
* A second search allows a key immediately before a separate
  ASCII string of the same width. Require an independent
  RIP-relative LEA into rsi and adjacent mov of the width
  into edx. This adds 2,889 candidates and resolves the
  remaining adapter. Keep the reference FDE and LEA offset.
  Each width pool lists the first sorted addresses followed
  by the additional addresses in sorted order.

## Whole-body selection

Freeze both stages and all payload candidates before examining
measured code. In the [comparison](linked-comparison.json),
A = `literal_scores_hex` and B = `payload_scores_hex` retain
one byte per candidate. Each score counts all mismatches of
a full linked body, varying one pool while holding the other
at index zero. Require nonoverlapping operands. Then A[i] +
B[j] − A[0] counts all unequal bytes for pair (i, j).
`initial_differences` and `differences` retain both histograms.
Require one zero in the final product and verify the full
selected body. All 1,560 bounded brute-force controls agree.
The controls reject both a corrupted target with no match
and a repeated candidate giving multiple matches.

The 52 winners use 52 distinct key addresses and 52 payloads.
The 712,944,896 losing pairs give 4,415,712,924 differences.
This establishes exact code through whole-body selection.
The adjacency assumptions, original literal contents, data
layout and concrete types remain unproven. No other function
or data receives credit.

## Results and controls

Compiler bodies agree on 2,239 bytes. Applying 52 PLT32,
52 PC32 and 52 GOTPCREL fields gives **2,860 of 2,860**
with no masks. All CIE and FDE checks pass. No LSDA is
attached. Shifting each field by eight gives 159 differences.
All 5,304 alternate single bindings fail with 15,119
differences. Every shifted start and single-byte compiler
perturbation fails comparison or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-adjacent-fields-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
