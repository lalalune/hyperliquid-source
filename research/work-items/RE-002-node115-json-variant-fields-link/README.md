# RE-002 · JSON variant fields

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Replay 45 short and 20 long SerializeStructVariant::serialize_field
methods. The [windows](windows.json) retain their [Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
IDs. Check the earlier compiler bytes and relocation geometry.
Strip only LLVM suffixes for the census lookup and retain all
equivalent compiler shapes. Fourteen sections describe synthetic
probes. The original schema, payload types and data contents
remain unknown.

## Disjoint evidence

Recheck six [string writers](../RE-002-node115-json-string-writers-link/)
and four [key writers](../RE-002-node115-json-compound-writers-link/).
Check the independent panic sequences at 0x2ebb830 and
0x4777cc0. Verify the 65 starts by 20 separate callers.
No helper, data or caller receives extra credit.

* Locate 14 position records for ser.rs line 747 column 42.
  Check 163 references pairing a position with the compiler
  message and panic slot. Each measured start has a unique
  nearest pair within 512 bytes, ranking by distance between
  FDE starts. For long methods additionally check the nearest
  key writer, its reserve call and the line 664 record next to
  its line 641 record.
* Scan 62,623 other FDEs of 192 to 2,048 bytes. Keep 9,056
  with direct calls or jumps to a verified reserve and 34
  adapters of 204, 207, 210 or 219 bytes with an intervening
  method. Short methods use the union. Long methods use the
  corresponding reserve pool. All 45 short and 16 long methods
  select direct candidates. Four long methods select adapters.
* Check disjoint RIP-relative LEAs followed by an edx or ecx
  length immediate with at most two intervening moves or LEAs
  in the [replayed](rebuild.py) instruction forms. Check widths
  against the compiler and restrict .rodata occurrences to
  ASCII alphanumeric or underscore content. Keep 3,927
  address and width pairs. These give 63 unique matches
  and two one-byte misses.
* Add 11,649 pairs by allowing keys immediately before a
  caller's RIP-relative address or after a string with an
  independent length in the caller. The 12 width pools list
  direct addresses sorted first, then sorted additions.
  `literal_proofs` gives reference FDE and LEA offset followed
  by the length instruction offset for direct candidates
  or the signed displacement for additions.

## Whole-body selection

Freeze both stages and all payload candidates before reading
any measured code. The [comparison](linked-comparison.json)
retains full-body mismatch counts as one byte per candidate.
For A = `literal_scores_hex` hold payload index zero fixed.
For B = `payload_scores_hex` hold key index zero fixed.
Require nonoverlapping fields. A[i] + B[j] − A[0] then
gives the full difference count for pair (i, j). Keep both
histograms in `initial_differences` and `differences`.
Require one zero in the final product and compare the full
selected bytes. In bounded samples compare every score
against brute force and reject zero or multiple survivors.
All 1,950 cell comparisons agree.

The 65 winners use 51 key addresses and 63 payloads.
The 672,466,665 losing pairs give 4,324,890,458 differences.
The key and payload choices use whole-body selection.

## Results and controls

Compiler bodies agree on 4,556 bytes. Resolving 105 PLT32,
235 PC32 and 85 GOTPCREL fields gives **6,215 of 6,215**
with no masks. All CIE and FDE checks pass. No LSDA is
attached. Shifting each binding by eight gives 435
differences. The 24,295 alternate single bindings fail with
82,353 differences. Every shifted start and single-byte
compiler perturbation fails comparison or invalidates a
relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-variant-fields-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
