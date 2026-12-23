# RE-010 #3924 · Deposit wrapper placement on Linux x86-64 node #115

Action dispatch, tested base f9da05f51bbdb6ffc24375b003743eac78660f8a.
All addresses are ELF virtual addresses in artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static offline analysis only.

## Evidence

Change types: non-ui

Proof of change: Can the four registered deposit wrappers be explained without
taking any placement from their own operands? The [wave 4 comparison](../RE-010-node115-timed-recording-wrappers-wave4/README.md)
checked target destinations against fixed addresses. This packet independently
predicts all 68 fields from other functions. Each FDE spans 2,228 bytes.

| Copy | Index | Wrapper | Raw differing bytes | Unexplained after prediction |
|---|---:|---|---:|---:|
| timed | 62 | 0x54f3d20 | 55 | 0 |
| timed | 91 | 0x54fb8d0 | 55 | 0 |
| recording | 62 | 0x5505970 | 55 | 0 |
| recording | 91 | 0x5514d40 | 56 | 0 |

Runtime logs: [offline.log](offline.log) records the observed edges, symbols,
helper extents, and all 272 field bytes in little-endian order. [scope.log](scope.log)
records counts and bytes at the tested base. These and verify.py, this note and
the manifest are the entire change. No new Rust, linked binary or registry edits.

Test results: Python 3.12.3, Capstone 5.0.7 x86-64 detail, pyelftools 0.32.
Run from repository root with Bash. The scope comparison moves with the catalogue.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-close23-action-dispatch-proof
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
python3 -B "$p/verify.py" --scope | cmp - "$p/scope.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both comparisons passed. The verifier rejects a bit flip at each of the 68
displacements, four first-instruction corruptions and each of four wrong
selector choices. make doctor passed. On the clean base make verify reached
tools/verify_packets.py and failed with “Packet file digest mismatch:
src/node115-agent-erase-state/nonce.rs”. Full suite and integration remain
with the coordinator.

## Observations and method

* verify.py checks the binary digest, decodes the EH header search table and
  checks PC-relative FDE starts, ranges and CIE markers. In each of six
  routers it locates a unique 92-way relative table with instruction-aligned
  landings, checks the dispatch instruction sequence and follows straight-line
  code and direct jumps to the first call for indices 62 and 91.
* Outer calls identify the four wrappers. The inner timed arms converge at
  0x55fa35c and call 0x55fbfe0. Recording converges at 0x55fb42c and calls
  0x55fbc70. Both key routers separately give 0x59d9710 for 62 and
  0x5434c30 for 91. Each selector is 220 bytes. Thus the shared handler
  does not imply a shared selector. The deposit field itself moves from
  +1613 to +1612 across indices.
* Compiler inputs are the archived rustc +1.95.0 ThinLTO object sections in
  wave 4 rebuilt.hex and the ELF relocation exports in records.json, pinned
  and checked per body. No recompilation here. The verifier projects offset,
  kind, addend, width and symbol, ignoring target_va and prior match results.
  For each copy, three disjoint peer FDEs (34, 53, 54) must match their
  archived non-field bytes and independently agree on all 12 shared keys
  covering 15 sites per wrapper. Only local check1 and check2 lose their
  Rust hash suffix across build groups. This correspondence and the names
  of the action arms are inferences. Recording check2 gives 0x5551920,
  timed gives 0x5551540. Mixing the two copies would break the prediction.
* The remaining two sites use the selector and inner calls above. Predictions
  for all four wrappers precede comparisons. Each signed field is destination
  minus four minus field VA, with ELF kinds 4 PLT32, 9 GOTPCREL and 2 PC32.
  The checks follow memcmp and unwind dynamic names, both panic GOT relative
  entries and the relocated IndexMap Location at 0x6493b30 (map.rs 762:26).
  All 8,640 other bytes compare directly. No code is patched or normalized
  in the final comparison. This is a held-out calculation on known records,
  with prior results visible during research.

## Scope and limits

The [scope packet](../RE-010-node115-action-dispatch-scope/README.md) supplies
independent entry and group sets. Matching exact FDE extents across components
gives 599 of 654 with comparisons. The 48 entry and 7 group absences total
121,527 bytes. The [mapped inventory](../RE-010-node115-action-dispatch-mapped-inventory/README.md)
three-router set instead includes nine callers and excludes group entries,
giving 51 absences / 144,106 bytes. These sets overlap. Neither fixes the
denominator. Private callees include 129 absences / 334,844 bytes with ownership
still to resolve. A comparison in another component does not transfer ownership.

Coordinator candidates are the four existing relocation-qualified windows above
for placement review only. The two 869-byte handler FDEs still need independent
compiled comparisons. The unwind ledger reports equal for three wrappers and
padding for 0x5514d40. This proof leaves that distinction intact and does not
establish helper body identity, full data or vtable closure, exception identity,
global layout or whole-ELF identity. The module stays at three accepted gates.
