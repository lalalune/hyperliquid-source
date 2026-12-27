# RE-005 #3912 · reference oracle change conversion at 0x46c83b0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static ELF VAs.
Action-wire inventory undecided, shared with risk. Ownership and identity remain open.

## Observation

FDE 0x12bc6a8 gives [0x46c83b0,0x46c866d). The three caller ranges from
[undecided.tsv](../RE-010-node115-action-wire-binary-inventory/undecided.tsv)
each have three calls through RELATIVE slot 0x64e6b40 followed by a 0x1a2
test. Both logs give the nine sites. This helper converts the wire record
before application. It does not emit serialized bytes.

The optional integer at +0 is rejected from 922337203685477580 inclusive
(tag 0x154, integer stored at result +8). The optional owned string at
+16 uses the signed-minimum capacity niche. Length above 100 gives 0x158.
Otherwise slots 0x64e4e60 and 0x64e4e68 lead to 0x43099f0 and 0x5c44b40.
Parse errors propagate. Missing conversion yields 0xaf. Success drops the
spare 0xaf via 0x42320d0. JA against zero and JAE against 1.0 at 0x4592b0
reject negative values and values at least one with 0x155. Unordered passes
these comparisons. NaN reachability is unknown. Success writes the integer
option at +8, double option at +24 and input bytes +40..42 unchanged at
+40..42, with tag 0x1a2.

## Inference and compiled experiment

Field names follow `src/node115-alt-trading-action-serialize/src/vote_global.rs`,
the [40-byte writer](../RE-007-node115-reference-oracle-config-change-rmp/README.md)
and [consumer](../RE-010-node115-vote-reference-oracle-changes/README.md).
The three byte fields are consistent with k, c and m. This body alone
cannot distinguish their names. The Rust probe uses the two observed
representations of r. It reuses the hash-checked
[decimal ABI probe](../RE-010-node115-vote-global-check-number/dec/src/lib.rs)
in scratch, specializing 0x154 for the observed store and adding 0x155.
The store does not prove a semantic error payload. The other error variants,
parser and converter remain stand-ins. No target bytes enter the build.

The only change between builds exposes a separate Error release function.
This makes rustc retain the eager drop call in check. Results for the 128
bytes starting at the parser call (target 0x46c8462, baseline +0xce, new
+0xcb), without shifting instructions within the span, are

| Build | Whole check | Equal at common positions | Equal excluding own relocations |
|---|---:|---:|---:|
| [Baseline](baseline.log) | 666 | 11/104 | 11/116 |
| [Shared drop](new.log) | 710 | 100/104 | 108/112 |

The common mask excludes four bytes each at +2,57,69,90,104,118 (decimal),
the union of both object relocation sets in this span. The target references
line up with the new set. The four remaining differences at +18,80,110,124
are branch displacements to parse failure, missing conversion and the two
range refusals. Separately, the parse error staging instructions at
0x46c8556..0x46c85b9 equal object +0x18d..0x1f0 raw (99/99).

**Whole function mismatch, +9 bytes.** Register assignment, return paths,
error stores and cleanup differ. Rust deallocation uses alignment 1 where
#115 passes flags 0 via 0x64df4a0. Calls are compared by role only. No
callee, unwind, linked address, runtime, gate or whole-ELF credit.

## Replay

From repository root with Python 3.11+, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 and Linux x86-64 std installed. RUSTC may point directly to
that compiler. Only scratch objects are built. Each log includes complete
body bytes, relocation records and compiler flags.

```sh
set -eo pipefail
p=research/work-items/RE-005-i3912-compiled-46c83b0-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
for mode in baseline new; do
  python3 -B "$p/replay.py" "$mode" | diff -u "$p/$mode.log" -
done
```

The replay checks integer and length comparison boundaries statically.
The new run rejects mutations to JAE, a parse-error load and the drop
relocation. No executable was linked or run.
