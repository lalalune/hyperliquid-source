# RE-005 · #3912 · Data references in the eleven Action dispatchers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Can the Rust sections and node
`.rodata` predict the jump tables and literal operands before the
dispatcher instructions are read?

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) for base `063072f73f03bb0cc5588e78754928db7c6f9a79` plus this packet and replay changes. Linux x86-64, Python 3.14.10, pyelftools 0.33 and rustc 1.95.0. All 29 focused Python tests, 98 action-wire Rust tests, eight alternate serializer tests and Clippy passed. Both pinned inventories reproduced.
- Proof of change: The [full before and after comparison](comparison.json) covers 11 previously registered FDEs. The raw count increased from 97,931 to 108,872 of 112,264 bytes. All 4,092 PC32 predictions hold. Of these, 1,351 were already placed and 2,741 are newly resolved. [Operand log](operands.tsv) lists each field, destination and whether it is new. The [resulting bytes](placed.hex) preserve the prior PLT32 placement.
- Runtime logs: [Builds, replay, previous failures and negative controls](validation.txt). Only independent Rust programs were executed. The node and visor were read as data.

## Inputs and method

[dispatch_data.py](dispatch_data.py) takes the established FDE starts,
independently compiled Rust sections and their four-byte relocation
fields from four earlier packets. The [alternate harness](../RE-010-alt-action-serializers/README.md)
supplies five 9,713 or 9,714 byte sections and the compiler's arm order.
The [single](../RE-010-i3912-action-serializer-2bcbbf0/README.md) and
[four-mode](../RE-010-i3912-action-serializer-match/README.md) harnesses
supply five more. The [serde dispatcher](../RE-005-node115-action-serialize-dispatch/README.md)
supplies the 10,621-byte section at `0x36b1600`. The last three harnesses
were rebuilt. The alternate harness's checked-in sections and Rust
object references were replayed. The existing source assignments and
reuse labels are unchanged.

The prediction function receives only the read-only data section and
its base from the ELF. It does not receive node instructions, previous
placed bytes, recorded link destinations or target jump table addresses.
Prior links and target bytes enter after all eleven predictions finish.

1. Read the 92 variant names, wire names and three unit names from
   [variants.rs](../../../src/action-wire/src/variants.rs). Sorting the
   archived alternate Rust jump-table addends gives a single permutation
   for its two dispatcher layouts. Check the compiler string references
   in that order. Apply the permutation to the other Rust bodies. Each
   arm starts at its first name LEA (`48 8d 05`) or four bytes earlier
   when preceded by `48 83 c6 08` or `48 83 c7 08`, which advances the
   receiver past the discriminant. This predicts the arm offset at every
   index. No arm addresses are read from the target records.
2. Scan four-byte boundaries of `.rodata` for signed 32-bit values that
   resolve to arm zero. Each table must uniquely match all 92 offsets
   relative to the start of that table. There are 1,012 checked entries.
3. For names of length 4, 8, 16 or 32, collect all occurrences aligned
   to their length. For each width choose the unique shortest range of
   starts containing one occurrence of every name at that width. Reject
   tied spans and duplicate occurrences inside the winning range.
   First occurrence alone is insufficient. For example, an aligned
   `Noop` occurs at `0x44ffc4` before the selected `0x459f6c`.
4. Concatenate the remaining variant identifiers in index order after
   `Action`, and the remaining wire names separately. Each full run
   occurs three times. Each table is closest to the same group for
   both runs. Assign the three unit-struct names by the unique shortest
   span within that group's region. These linker layout rules are
   inferences specific to the pinned image.
5. For each PC32 field at offset *p* write destination minus
   (function start + *p* + 4). Require all existing placements to agree.
   Compare all eleven complete extents. Reject a shift of eight bytes
   at every data operand. The tests also corrupt each table slot,
   truncate tables, break a name run, introduce ambiguous choices and
   corrupt a byte outside the linker fields.

| Table family | First table | Identifier run (1,233 bytes) | Wire run (1,247 bytes) | Dispatchers |
| --- | --- | --- | --- | ---: |
| 0 | `0x60946c` | `0x60dc8a` | `0x60c489` | 4 |
| 1 | `0x799dec` | `0x79d5a6` | `0x79c717` | 3 |
| 2 | `0x9146b4` | `0x916c06` | `0x91619a` | 4 |

## Replay blocker and scope

Registering the new bytes exposed two assumptions in local evidence
validators. [The dispatcher verifier](../RE-005-node115-action-serialize-dispatch/verify.py)
required the original unlinked window to be the current registry entry.
[Wave 1](../RE-010-i3912-action-wire-relocations-wave1/rebuild.py) removed
only its own placements before checking the compiler digest, leaving
later PC32 bytes in the hash. Both failures are in the log. For this
specific successor the first verifier checks each placed PC32, reverses
the placements, checks the original digest and compares the preserved
entry to windows.json. Wave 1 uses its retained candidate with matching
identity and repeats its original masked digest, double build and staged
coverage checks. No prior comparison, source archive or original log
changed.

Of 11 selected windows, zero are raw-equal, 11 match outside the
remaining call fields, and zero fail that comparison. All 999 residual
masks are four-byte PLT32 operands, listed individually in the report.
The next question is whether independent callee evidence can distinguish
the different serializer specializations at those sites. No new code
coverage, jump-table data credit, whole-component denominator or gate
change is claimed.

## Reproduction

From the repository root, with the existing offline cargo cache,
Python capstone and numpy, and cached pyelftools:

```sh
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
libs=$(uv run --offline --with pyelftools==0.33 python -B -c 'import elftools,pathlib;print(pathlib.Path(elftools.__file__).parents[1])')
export PYTHONPATH="$PWD/tools:$libs"
d=research/work-items/RE-005-i3912-action-dispatch-data
a=research/work-items/RE-005-node115-action-serialize-dispatch
out="$PWD/work/aw16/next115/dispatch-link/serde"
make doctor
make reproduce
python3 -B research/work-items/RE-010-alt-action-serializers/rebuild.py
python3 -B research/work-items/RE-010-i3912-action-serializer-2bcbbf0/verify.py
python3 -B research/work-items/RE-010-i3912-action-serializer-match/verify.py
bash "$a/build.sh" "$out"
python3 -B "$a/verify.py" --build-dir "$out"
python3 -O -B research/work-items/RE-010-i3912-action-wire-relocations-wave1/rebuild.py --double-build --stage
python3 -B "$d/dispatch_data.py"
python3 -B -m unittest -v tests/test_action_wire_dispatch_data_115.py tests/test_action_wire_action_serialize_dispatch_115.py tests/test_action_wire_i3912_relocations_wave1_115.py tests/test_action_wire_i3912_serializer_2bcbbf0_115.py tests/test_alt_action_serializers_115.py tests/test_action_wire_reuse_callee_audit_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
cargo +1.95.0 clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$d" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
