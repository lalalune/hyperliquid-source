# RE-004 #3913 · Default rate lanes in the two FeeTrial JSON readers

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 46381636e5 plus the existing [optional-state model](../RE-004-fees-optional-state/).
All addresses are ELF VAs with exclusive ends. Two selected serde_json
dependency specializations. No gate change.

## Evidence

The readers are reached through the following chains. The middle entries
are Option wrappers. Both have a single call to the corresponding reader
at wrapper +283 and a table of three one-byte names in order b, n, e.

| UserFeeState | Option | Key table | FeeTrial | Raw bytes | RELA |
|---|---|---|---|---:|---:|
| 0x1e93670 | 0x22a6710 | 0x6440660 | 0x1e72a10..0x1e732fd | 2079/2285 | 53 |
| 0x401e9c0 | 0x4518790 | 0x64767f0 | 0x4011720..0x401204b | 2137/2347 | 54 |

At 0x1e72e5c and 0x1e72ebe the first reader calls the four-element
array routine 0x1e3f860. Zeroing at 0x1e72ed8 and 0x1e72fe4 supplies
missing lanes. On the sequence path 0x1e730ae calls 0x1e3d990,
identified by the compiled NaiveDateVisitor. The successful copy writes
the two rate arrays at output offsets 0 and 32. Both readers use
the missing-field format at 0x4325c4 and duplicate-field format at
0x43351a. The missing field key at 0x5d2392 or 0x7c1efa is e.
The invalid-length descriptions resolve to "struct FeeTrial with 3 elements"
at 0x5d2c72 and 0x7c27f3. The Expected methods at 0x292dc50 and
0x3c4d2b0 both refer to "struct FeeTrial".

## Implementation and comparison

build.sh removes the derived FeeRateMap default in a temporary copy of
state.rs and appends trial.rs. Initializing each lane in a loop produces
both complete target shapes. The original derived zero array yields
2207 and 2269 bytes, 78 short in each case. The explicit loop is a
code-generation hypothesis. Both defaults have the same observed zero
values. The second context adds a user of std::io::Error to reproduce
the inlined cleanup. Its Error drop target is 0x3f38b20, versus
ErrorCode drop at 0x1daeb80 in the first context.

Two builds agree on each complete STT_FUNC, CFI and LSDA. The two
functions differ in extent and fixed bytes. Each has exactly one shape
in .text. Zero raw-equal functions. All 4216/4632 raw-equal bytes and
107 four-byte PC32, PLT32 and GOTPCREL fields are accounted for by
the original code and S + A - P placement, with addend -4. Bindings
are hypotheses checked against the target. All single-bit changes,
eight-byte shifts of each binding and both changed extents are rejected.
census.json includes original bytes, unwind and dynamic references.
bodies.bin contains the compiler output before placement.

The same builds place 18 supporting bodies per reader, including the
parent, wrapper, four-lane array, date visitor and Expected formatter.
The second-level destinations are inferred from target displacements.
These rows, including previously registered helpers, receive no credit.
The three source positions agree by suffix, line and column with the
vendored serde_json 1.0.152 build. File lengths and prefixes differ.
The string Expected vtable slot reaches 0x5c4f180. Its body and full
data, transitive helper and linked-image identity remain open.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, Capstone 5.0.7, GNU nm and Rust 1.95.0. build.log records the
model and dependency lock hashes. Only local model tests execute.
They cover date boundaries, negative zero, missing/default fields,
duplicate keys, JSON whitespace, sequence length and array widths.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-trial-json
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use census.py --write to regenerate the two comparison files. Next check
the alternate collection visitors at 0x2b537f0 and 0x46fb490. The
component denominator and whole-ELF equivalence remain unresolved.
