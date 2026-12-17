# RE-002 · JSON reader and raw value references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Eleven complete `serde_json` FDEs from the ThinLTO probes. This comparison
keeps the census identities and the 46 references previously placed in the
[external slots packet](../RE-002-node115-thinlto-external-slots-link/).
The new placements recover 197 more bytes over the previous comparisons.

| Census | FDEs | Compiler equal | Prior equal | Linked equal / extent | Retained references | Added references |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Wave 3](../RE-002-node115-thinlto-wave3-census/) | 5 | 1,483 | 1,547 | 1,670 / 1,670 | 16 | 32 |
| [Wave 4](../RE-002-node115-thinlto-wave4-census/) | 6 | 1,457 | 1,570 | 1,644 / 1,644 | 30 | 20 |
| Total | 11 | 2,940 | 3,117 | 3,314 / 3,314 | 46 | 52 |

## Evidence

- Verify the compiler sections, ELF relocations, retained bindings and
  prior partially linked bytes with the [Result verifier](../RE-002-node115-json-result-thinlto-link/).
  Only outside functions serve as witnesses. Check prior body hashes and
  FDE extents, including error constructors, integer parsing, collection
  growth, response serialization and allocation. Check seven compiler
  templates, ignoring their own relocation fields for classification only.
  An additional class of 85-byte helpers calls a prior error constructor.
- Find zero-size, alignment-one expectation tables through the relative
  pointer to a 25-byte formatter. There are 17 u8, 12 unit and 22 string
  candidates. Three-byte literals come from strings quoted in those
  formatters. Also retain 48 read.rs and six value.rs locations identified
  by path and column. A source reference to an external anonymous object
  can have multiple candidate tables. Roles and size filters are hypotheses.
- Scan the GOT for neighboring references to the 256-byte JSON escape map
  and lowercase hex digits. Two outside 624-byte functions load both
  pointers. These are the candidates for `format_escaped_str`. Check other
  indirect calls against relative relocations to verified peers.
- Repeat candidate discovery replacing all 3,314 measured bytes by 0xa5
  in memory. The digest of all inputs, roles and candidates is unchanged.
  The [sequence verifier](../RE-002-node115-json-sequence-thinlto-link/)
  groups repeated symbols and checks that operand ranges are disjoint.

## Comparison

The [report](linked-comparison.json) retains 648,420,154 combinations as
per-candidate mismatch scores and complete histograms. Only one combination
per function yields an exact result. The 602 sampled full Cartesian
comparisons cover successful, missing and ambiguous selections. Check all
bytes with no mask, the CIE/FDE records, all 98 individual binding
shifts, 22 shifted starts and 3,314 one-byte source mutations.

Address selection uses full target comparisons. The reference assignments
are not independent predictions. Helper semantics, original types,
package graph and whole-ELF equality remain open.

## Offline replay

The [log](offline.log) compares two retained roots for the locked
w3_revm41, w3_matrix and w3_alloy25 probes. Use Rust 1.95.0, Python 3.14
and Capstone 5.0.7. Static analysis only.

```sh
set -e
p=research/work-items/RE-002-node115-json-reader-slots-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
