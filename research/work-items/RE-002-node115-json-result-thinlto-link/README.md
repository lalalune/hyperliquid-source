# RE-002 · ThinLTO Result cleanup involving JSON

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet completes 34 rust-core windows without adding any ranges.
The compiler symbols include serde_json on either side of a Result.
The active labels truncate 22 of those symbols. The full census lists
two possible source names for nine functions and three for one function.
Compiler types and inferred helper identities remain candidates.

| Census | FDEs | Original equal | Prior equal | Linked equal / extent | Retained references | New references |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Wave 2](../RE-002-node115-thinlto-wave2-census/) | 12 | 1,221 | 1,373 | 1,416 / 1,416 | 38 | 15 |
| [Wave 3](../RE-002-node115-thinlto-wave3-census/) | 22 | 3,112 | 3,490 | 3,585 / 3,585 | 95 | 32 |
| Total | 34 | 4,333 | 4,863 | 5,001 / 5,001 | 133 | 47 |

## Placement

* Check all earlier [external slots](../RE-002-node115-thinlto-external-slots-link/)
  and original sections against the rebuilt objects. Reconstruct the
  earlier raw partials including zeros. Exclude all measured FDEs before
  constructing additional candidate sets.
* Match outside helper shapes ignoring only each helper's compiler
  relocations. Six 242-byte ErrorCode candidates, 77 I/O candidates
  at 206 bytes and 32 content cleanup candidates at 445 bytes survive.
  The filter probe supplies two other cleanup shapes with four candidates
  each. The 170-byte I/O probe found no match, so both compiler forms
  contribute to a single I/O pool.
* Two transaction probes have no exact shape. Include the 29 outside
  128–255 byte cleanups with two allocator references and a final
  indirect jump through RAX. The 529-byte JSON value probe has ten
  alternatives, none usable for this caller. Include 256–1,023 byte
  FDEs with multiple allocator references, an overflow panic and unwind
  path, and a repeated direct call. The selected helper at 0x4873760
  spans 417 bytes. Matching this operand establishes neither a serde_json value type nor that helper's
  implementation.
* Search aligned .rodata words for all three seven-entry jump tables,
  computing every offset from the compiler's local addend and each
  possible table base. Check all selected branches stay inside the FDE.
  For the 832-byte filter probe, search separately for its exact Once
  panic text and compiler file, line and column. Each yields 36 candidates.

## Checks

The [comparison](linked-comparison.json) records all axes, scores and
histograms. Including inconsistent repeated symbol assignments as
negative controls gives 2,069,442,916 possible operand combinations.
Most come from the filter probe. Sum the constant difference count
and the scores of the disjoint four-byte fields. Compare the histograms
with explicit complete-body Cartesian trials on bounded samples with
one, zero and two exact results. Reject nonunique and absent matches.
Require the unique exact assignment for each caller to bind repeated
source symbols consistently.

Use the [map-value verifier](../RE-002-node115-json-map-value-seeds-link/)
to check each selected complete FDE, placed CIE/FDE bytes, 180 individual
reference shifts, 68 start shifts and 5,001 compiler-byte corruptions.
The unmasked linked comparison gains 138 raw bytes. This is a
target-informed selection experiment. Helper bodies, tables, unwinding,
original types, build graph and whole-ELF equivalence receive no credit.

## Offline replay

The [log](offline.log) compares the two retained object roots from
six locked Rust 1.95.0 harnesses. Use Python 3.14 and Capstone 5.0.7.
Only static analysis runs on the target.

```sh
set -e
p=research/work-items/RE-002-node115-json-result-thinlto-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
