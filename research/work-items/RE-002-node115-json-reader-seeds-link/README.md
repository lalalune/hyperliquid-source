# RE-002 · JSON reader seeds

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope is ten remaining [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
JSON parser, map-key and sequence-element methods. No new ranges or
first-party credit. The complete unmasked comparisons are 1,653 raw
bytes equal before linking, 1,781 with the earlier partial placements
and 1,849 of 1,849 after 18 additional placements.

## Earlier evidence

The [vendor peer experiment](../RE-002-i3929-vendor-peer-relocations/)
supplies six partials. Keep all 32 previously resolved references and
replay every rejected candidate against its original archive. Validate
the retained zero fields and all previous hashes. The other four methods
retain their original compiler sections. Use the
[map-value verifier](../RE-002-node115-json-map-value-seeds-link/)
for scoring, controls and CIE/FDE comparisons. It takes the current
packet's caller and candidate lists as independent inputs.

## Candidate sets

Use no measured operand as a witness. Check previous key and element
lookahead helpers in their own complete FDEs. Recompile the Wave 13
probe. For additional helper candidates, match exact FDE sizes and
every byte outside the helpers' typed relocations. This yields two
202-byte tag readers, four 382-byte unsigned-byte readers and two
94-byte error helpers. The two tag readers agree on the string-reader
slot. The four byte readers agree on an invalid-type slot targeting
one of the 94-byte helpers. Check allocator, copy and panic bindings
against [external slots](../RE-002-node115-thinlto-external-slots-link/).

| Method | Count | Candidate set per method |
| --- | ---: | --- |
| `next_key_seed`, 104 bytes | 2 | Six lookahead methods × two tag readers |
| `next_key_seed`, 265 bytes | 5 | Six lookahead methods × 45 reader locations |
| `next_element_seed`, 102 bytes | 2 | Six element checks × four byte readers |
| `ParserNumber::visit`, 112 bytes | 1 | 8,325 possible zero-sized visitor tables |

Locations have a dynamic pointer to the `serde_json/src/read.rs`
suffix at line 570 column 9. The [release survey](../RE-002-node115-serde-json-release-sites/)
limits inference from this line. The visitor pool requires the compiler's
25-byte expectation formatter shape around a variable string pointer
and length, the length within the read-only section and the zero-sized
table header. The matching table is evidence for this caller only.
Helper shapes and formatter data receive no equivalence credit. Concrete
seed types and the original package graph remain open.

## Checks

The [comparison](linked-comparison.json) retains 9,747 full-function
trials including 9,737 rejected alternatives. Each winning body has
one unique zero-mismatch tuple. All 50 one-at-a-time destination shifts,
20 start shifts and 1,849 compiler byte perturbations either change a
comparison or fail the compiler-operand guard. Both retained build
roots yielded the same three outputs in the [offline log](offline.log).
No target or probe executable ran.

## Offline replay

Python 3.14, Rust 1.95.0, Capstone 5.0.7 and cached packages are required.

```sh
set -e
p=research/work-items/RE-002-node115-json-reader-seeds-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
