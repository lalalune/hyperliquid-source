# RE-011 #3918 · Which position-reader exceptions survive the extent mismatch?

Component `evm`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. MIT. Static, non-UI.
All ranges are ELF virtual addresses with exclusive ends.

## Evidence

The retained one-CGU Rust reader for 0x0800 reproduces **354/354 bytes**
in two ranges after local placement. Its exception model predicts the
65-byte language-specific data area (LSDA) at 0x2d1074 and three alignment
zeros. The same rules work on 0x0813. These are partial comparisons.
The complete bodies still differ.

| Reader | Target range | Same ranges before relinking | After | Outside ELF RELA before → after |
|---|---|---:|---:|---:|
| 0x0800 | 0x38e13cd..0x38e145e | 136/145 | 145/145 | 125 → 129/129 |
| | 0x38e1685..0x38e1756 | 194/209 | 209/209 | 151 → 153/153 |
| 0x0813 control | 0x38e4505..0x38e4593 | 133/142 | 142/142 | 122 → 126/126 |
| | 0x38e47ab..0x38e487c | 195/209 | 209/209 | 151 → 153/153 |

[Baseline](baseline.log) keeps the original entry placement and applies
the exception model at compiler offsets. The narrow table agrees in
49/68 bytes, wide 47/68. [Replay](replay.log) includes the frozen bytes
at corresponding ranges used in the table above, every recalculated
field offset, raw comparisons, all nine rows and all 23 call classifications.
Both tables now agree in 68/68. Zero masks. The six additional equal bytes
outside RELA per reader are local branch displacements.

## Method and limits

[compare.py](compare.py) pins the [step2-a](../RE-011-node115-i3918-step2-a/README.md)
Rust 1.95.0 one-unit ThinLTO object extracts and binding records. It uses
the actual FDE start, extent and LSDA pointer. The first range starts at
argument setup for the fifth Alloy error drop and ends after the third
allocation check. Its translation follows the unique position call.
The second runs from the first allocation failure setup to function end,
anchored by that end. Each starts from raw compiler bytes. External
references use the retained symbol hypotheses, addends and TLS conventions.
Local branches use the compiler's destinations translated by range, with
the entry epilogue fixed. No target displacements are copied.

The exception model uses the fourth drop and tuple failure call as two
further alignment anchors. Narrow shifts in call order are −14, −44,
−41 and −24 bytes for fourth drop, lookup, type failure and end. The
landing pads come from compiler instruction boundaries. The first four
drops and tuple failure share the catch at 0x38e16d2. The fifth drop has
no local handler. Failure allocating 32 bytes reaches the 160-byte buffer
cleanup at 0x38e16b7. The summary call has payload cleanup at 0x38e173d.
An exception dropping that payload routes to 0x38e1750. The action and
range rules are inferred from static analysis. This is a modeled table,
not an extracted compiler LSDA. Each width rejects a shifted table,
ten pad/action mutations, 24 single-field changes and two shifted ranges.

The full narrow comparison remains 225 equal bytes at common offsets
out of 1,782, with 24 extra compiler bytes. Wide remains 250/1,676 with
32 extra. The heavy locked harness was not rebuilt. No runtime, helper
identity, registry, whole-ELF or gate claim. Identity stays false.
The next question is which tuple representation avoids the extra load
before drop three and the additional short-input staging before drop four.

## Reproduce

From repository root with Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33.
Only the retained evidence and `artifacts/node/115/hl-node` are read.

```sh
set -eo pipefail
p=research/work-items/RE-011-i3918-compiled-38e1060-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -IB "$p/compare.py" . baseline | diff -u "$p/baseline.log" -
python3 -IB "$p/compare.py" . replay | diff -u "$p/replay.log" -
```
