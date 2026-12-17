# RE-002 · JSON readers, seeds and custom errors from fork probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Thirty-three complete functions retain their existing dependency attribution,
IDs, original compiled inputs and historical placements. All comparison
bytes are unmasked.

| Census | FDEs | Compiler equal | Prior equal | Linked equal / extent | Earlier fields | New fields |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Wave 2](../RE-002-node115-zforks-wave2-byte-matches/) | 29 | 7,184 | 7,567 | 8,230 / 8,230 | 96 | 170 |
| [Wave 3](../RE-002-node115-zforks-wave3-byte-matches/) | 4 | 957 | 1,125 | 1,212 / 1,212 | 42 | 22 |
| Total | 33 | 8,141 | 8,692 | 9,442 / 9,442 | 138 | 192 |

## Earlier placements

The [peer analysis](../RE-002-i3929-zforks-vendor-peer-relocations/)
includes 20 of these functions as partial placements. Thirteen measured
functions also occur in its witness list, twelve of them as peers of
these partials. Preserve the earlier comparison and rejected trials,
verify the original sections, rebuild every accepted historical reference
from the peer report, and check the earlier byte counts.

For the new trial, start from each complete unlinked compiler section.
Solve all 330 operands independently of the peer assignments. Check
agreement with all 138 previous assignments after selection. Keep both
the historical peer relationships and all original census aliases in
the [report](linked-comparison.json).

## Candidate discovery

- Retain the pinned [external bindings](../RE-002-node115-thinlto-external-slots-link/)
  by ELF kind and name. Reuse independently generated domains for
  [readers](../RE-002-node115-json-reader-slots-link/) and
  [errors](../RE-002-node115-json-error-thinlto-link/).
  Check FDEs and hashes of 34 outside reserve candidates, four
  `ignore_value` and three string visitor candidates.
- Accept outside FDEs of 1,024 through 16,384 bytes that call both a
  candidate for `peek_error` and one for `has_next_key` using direct
  instructions. Both calls must decode as calls in Capstone.
  There are 630 such candidates. These and the specific reference roles
  are hypotheses.
- Check expectation tables, source locations, compiler constant-pool
  elements, format strings and other literal matches. For the four
  eight-entry switch tables, use only the compiler's table relocations,
  node read-only data and FDE start/length metadata. Keep all four
  alternatives and check all eight signed offsets per table.
- Repeat candidate discovery with the entire 9,442-byte measured cohort
  overwritten with 0xa5 in a temporary memory image. Require the same
  digest across domains, roles and evidence.

## Selection and limits

The [whole-body scorer](../RE-002-node115-json-sequence-thinlto-link/)
groups repeated symbols and checks disjoint operands. Save all mismatch
histograms for 3,508,315,265 combinations and check them against 1,709
explicit Cartesian trials spanning absent, unique and ambiguous solutions.
Each real body has one successful combination. Verify all linked CIE/FDE
records, 330 individual operand shifts, 66 shifted starts and all 9,442
individual source-byte mutations.

The unique whole-body selection uses target comparisons. Only 750
additional matching caller bytes count. This leaves helper semantics,
original source types, actual package forks and whole-ELF equivalence open.

## Offline replay

The [log](offline.log) compares retained compiler objects against a
second offline locked build with Rust 1.95.0. Python 3.14 and Capstone
5.0.7. Static ELF analysis only. With retained objects, supply a root
containing `w2` and `w3` directories with the saved ThinLTO objects.

```sh
set -e
p=research/work-items/RE-002-node115-json-zforks-seeds-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root"
done
```
