# RE-002 · Serde JSON enum readers in node #115

Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of the 162 remaining
[enum readers](../RE-002-node115-serde-enum-reader-placements/README.md).
The earlier 69 full matches keep their original evidence. This packet
adds no ranges. All byte counts cover complete, unmasked functions.

| Cohort | FDEs | Compiler bytes equal | Earlier bytes equal | Linked bytes equal / extent | Added references |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Wave 2](../RE-002-node115-serde-monomorph-wave2-census/) | 84 | 25,300 | 28,097 | 28,771 / 28,771 | 169 |
| [Wave 3](../RE-002-node115-serde-monomorph-wave3-census/) | 78 | 23,347 | 25,124 | 25,566 / 25,566 | 121 |
| Total | 162 | 48,647 | 53,221 | 54,337 / 54,337 | 290 |

The 1,116 additional equal bytes come from whole-function trials.
All 153 rejected earlier predictions remain in the original
[partial comparison](../RE-002-node115-serde-json-variant-link/partial-comparison.json).
The enum stand-ins in those harnesses already used target-informed
metadata. No original application variant identity, helper or static data
credit, package revision, build graph or whole-ELF equivalence follows.

## Method

1. Pin the dispatcher reconciliation and both earlier reader files.
   Recompile 60 distinct section bodies from the original locked probes.
   Check each complete section, relocation type, offset, addend, size and
   target FDE. The Wave 3 object with 74,550 section headers uses the
   extended section count and an associated `SHT_SYMTAB_SHNDX` table.
   Read both for symbols whose section index does not fit the primary field.
   Enumerate 389 candidate compiler symbols. Preserve the original name
   and all aliases for each template. The selected representative differs
   from the original name in 85 cases with identical section hashes.
2. Retain all 1,212 established placements. Require agreement with every
   byte of the previous partially linked archive, including unresolved
   zeros. Generate the following choices before scoring any held-out
   fields. Exclude all 231 reader FDEs from outside code evidence.

| Reference | Sites | Candidate generation |
| --- | ---: | --- |
| `Visitor::visit_str` | 50 | 669 external FDEs with a decoded call or jump to an `unknown_variant` candidate and an address calculation for contiguous string slices |
| `Error::fix_position` | 2 | Nine external 85-byte FDEs with matching compiler bytes outside their own relocations |
| Variant expectation | 114 | 467 zero-size, alignment-one tables pointing to a 25-byte formatter for `variant identifier` |
| Unit expectation | 8 | 31 corresponding tables for `unit` or a `unit struct ` description |
| Constants | 116 | Ordered string arrays and their dynamic relocation pairs, literal positions in the same array or a complete compiler lookup table |

The 139-byte `unknown_variant` template admits eight outside FDEs.
Helper shape comparisons ignore only their own compiler relocation
fields for classification. The unit formatter class permits a longer
description of a unit struct. Neither helper shapes nor their labels
establish an exact helper-body match.

3. Link each signed PC-relative operand using the proposed symbol or
   GOT slot plus addend minus the field address. Check all 576 PC32,
   610 PLT32 and 316 GOTPCREL operands. Source literals tied to a table
   vary together. Require disjoint offsets and a unique zero-difference
   combination for each reader. The [report](linked-comparison.json)
   records complete candidate pools, ordered axes, per-axis scores and
   combination histograms. The score for each of 7,913,134 combinations
   is the fixed mismatch count plus the sum of its axis entries.
   Explicit Cartesian enumeration of those scores agrees with the
   histograms. In every reader, independently relink a bounded product
   with one, zero and repeated exact choices. The latter two must fail
   selection.
4. Compare the chosen compiler representative again on every target byte.
   Check each CIE and FDE after placement and any associated LSDA.
   Shifting every reference separately by eight produces 1,536 differences
   across 1,502 controls. All 324 shifted starts fail. Every single-byte
   compiler perturbation changes the result or invalidates the source
   operand. Both [offline runs](offline.log) produced identical archives
   and comparison reports using the paired retained compiler roots.

## Offline replay

Run with Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached packages.
Neither the target nor the probes need to run.

```sh
set -e
p=research/work-items/RE-002-node115-json-enum-access-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
