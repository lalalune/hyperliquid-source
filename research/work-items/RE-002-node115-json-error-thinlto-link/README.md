# RE-002 · ThinLTO JSON error constructors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Seven complete FDEs for `serde_json::error::Error` implementations of
Serde's deserialization error constructor `custom`. These retain their
existing census IDs and all earlier [partially linked references](../RE-002-node115-thinlto-external-slots-link/).

| Census | FDEs | Compiler equal | Prior equal | Linked equal / extent | Retained references | Added references |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Wave 2](../RE-002-node115-thinlto-wave2-census/) | 2 | 602 | 666 | 762 / 762 | 16 | 24 |
| [Wave 3](../RE-002-node115-thinlto-wave3-census/) | 1 | 326 | 366 | 410 / 410 | 10 | 11 |
| [Wave 4](../RE-002-node115-thinlto-wave4-census/) | 4 | 692 | 756 | 868 / 868 | 16 | 28 |
| Total | 7 | 1,620 | 1,788 | 2,040 / 2,040 | 42 | 63 |

## Candidates

1. The [Result verifier](../RE-002-node115-json-result-thinlto-link/)
   checks the compiler bodies, ELF relocations and 42 earlier assignments.
   Check the full bytes of independent [standard I/O drop](../RE-002-node115-wave20-alloc-drop-link/),
   [JSON drop](../RE-002-node115-json-io-cleanups-link/) and
   [error formatting](../RE-002-node115-json-error-tables-link/) peers.
   Resolve relative GOT pointers to the latter.
2. Check compiler table shapes, their relocations and the target's
   read-only data. There are 175 candidates for the writer table,
   52 for the zero-size `Error` debug table and 40 panic locations
   with an alloc string path and matching column. Find all occurrences
   of the compiler panic text and the two formatting patterns.
3. Four functions address a six-element array of string lengths and a
   six-pointer table. The lengths are 25, 27, 27, 29, 34 and 34. The
   matching texts describe invalid IP and socket address syntax. Retain
   all nine pointer tables and nine occurrences of the length array.
   These strings suggest input types but do not uniquely identify them.
4. Classify external formatting candidates through three code shapes.
   Retain 101 nine-byte reference adapters, 15 43-byte functions ending
   in an indirect tail jump, and 2,286 constant formatters. These
   classes and the reference roles are hypotheses. Require identical
   candidates after replacing every measured function with 0xa5 bytes
   in a temporary in-memory copy.

## Selection and controls

Use the [sequence verifier](../RE-002-node115-json-sequence-thinlto-link/)
for grouped references, disjoint operand validation and complete score
histograms over 49,719,578,388,480,000 combinations. The
[report](linked-comparison.json) includes each candidate score, all
histograms, and 564 explicit Cartesian controls covering no, one and
multiple matches. Each real body admits one complete match. Check all
2,040 bytes without masks, CIE/FDE reconstruction, 105 changed binding
controls, 14 shifted starts and 2,040 single-byte compiler mutations.

Selection uses the target functions. Only 252 bytes beyond the prior
placements are newly verified. Original input types, helper semantics,
package graph and whole-ELF equivalence remain open.

## Offline replay

The [log](offline.log) compares two retained roots for the locked
sv1, sv2, w3cs and w3_alloy25 probes. Use Rust 1.95.0, Python 3.14
and Capstone 5.0.7. Static analysis only.

```sh
set -e
p=research/work-items/RE-002-node115-json-error-thinlto-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
