# RE-002 · ThinLTO JSON sequence and tuple readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These 16 sequence and three tuple readers keep their existing IDs,
original compiler candidates and [earlier external references](../RE-002-node115-thinlto-external-slots-link/).
No additional ranges. All reported matches cover complete unmasked FDEs.

| Census | FDEs | Compiler equal | Prior equal | Linked equal / extent | Retained references | Added references |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Wave 3](../RE-002-node115-thinlto-wave3-census/) | 4 | 2,515 | 2,671 | 2,870 / 2,870 | 39 | 53 |
| [Wave 4](../RE-002-node115-thinlto-wave4-census/) | 14 | 7,452 | 7,902 | 8,655 / 8,655 | 114 | 199 |
| [Wave 5](../RE-002-node115-thinlto-wave5-census/) | 1 | 787 | 823 | 885 / 885 | 9 | 17 |
| Total | 19 | 10,754 | 11,396 | 12,410 / 12,410 | 162 | 269 |

## Candidate generation

1. Read the original sections and each ELF relocation with the
   [Result verifier](../RE-002-node115-json-result-thinlto-link/).
   Check all 162 earlier calls against the archived partially linked
   bytes and the independent external slot map.
2. Exclude all measured FDEs. For external helper classification only,
   compare the 27 compiler helper sections ignoring their relocation
   fields. Supplement these candidates with
   [error constructors](../RE-002-node115-json-reader-error-copies-link/),
   earlier [collection](../RE-002-node115-collections-monomorph-census/),
   [iterator](../RE-002-node115-wave20-sysroot-mono-census/) and
   [sysroot](../RE-002-node115-sysroot-residual-census/) census symbols,
   and [invalid_length](../RE-002-node115-rmp-serde-json-monomorph-census/)
   compiler shapes. Check the FDE extent and body hash or compiler shape
   for every selected peer.
3. Decode additional outside code candidates. Accept an 85-byte error
   helper calling a 71-byte constructor, a 256–767 byte visitor calling
   a candidate element check, a 256–2,047 byte reader calling peek_error,
   or a Result cleanup of the probe's length calling an ErrorCode cleanup.
   Size ranges and call roles are hypotheses.
4. Require zero-size, alignment-one tables with a 25-byte expectation
   formatter. The underlying strings denote a sequence or an array
   length. There are 474 sequence and 125 array candidates. For panic
   locations, check the dynamic pointer, file suffix and column.
   The 46 read.rs and 86 de.rs candidates include line changes.
5. Repeat every candidate derivation with all 12,410 measured text bytes
   replaced by 0xa5 in a temporary in-memory copy. Require identical
   digests of the candidate lists, reference roles and evidence.
   Restore no data from measured code into the compiler bodies.

## Selection and checks

The [comparison](linked-comparison.json) stores each domain, grouped
reference, per-candidate difference count and complete mismatch
histogram. Repeated uses of one symbol share one destination. Check
that no relocation spans overlap. Summing the scores across disjoint
operands represents 846,776,062,777,999,764,510,720 combinations
without constructing each body. Verify histogram counts against the
product of domain sizes. For every block of up to five varying axes,
compare additive scores with explicit whole-function Cartesian trials.
The 4,438 sample comparisons include one, zero and multiple matches.
Reject absent and nonunique selections.

Check the final linked bytes, placed CIE/FDE records, all 431 individual
binding shifts, 38 shifted starts and 12,410 source-byte perturbations.
Only the 1,014 additional equal bytes in the callers count. This
target-informed selection leaves helper semantics, table data, actual
Rust types, package graph and whole-ELF equivalence open.

## Offline replay

The [log](offline.log) compares two retained roots for the locked
w3cs, w3_matrix and w5_serde_http probes. Use Rust 1.95.0, Python 3.14
and Capstone 5.0.7. Static analysis only.

```sh
set -e
p=research/work-items/RE-002-node115-json-sequence-thinlto-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
