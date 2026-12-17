# RE-001 · Timed bucket references

Foundation utilities #3906, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which of the 254 masked operands in the eight [timed bucket
functions](../RE-001-node115-foundation-bucket-run/) can we predict
from separate callers and data? The [Rust
implementation](../../../src/node115-base/src/bucket_guard/timed.rs)
brackets a callback with monotonic timestamps, acquires a shared map
and records an observation. Two callbacks compile inline. The remaining
six dispatches include an opaque call to application code.

| Start | Callback | Before | After | Size |
| --- | --- | ---: | ---: | ---: |
| 0x2c7e0b0 | Order work | 932 | 1052 | 1055 |
| 0x422cff0 | Restart with checked product or fallback | 947 | 1071 | 1071 |
| 0x422dbb0 | Pruning | 912 | 1035 | 1039 |
| 0x4780430 | Clear the lock counter at +24 | 915 | 1039 | 1039 |
| 0x5617370 | Reset counters | 937 | 1036 | 1039 |
| 0x5617780 | Order work | 952 | 1051 | 1055 |
| 0x5617ba0 | Order work | 952 | 1051 | 1055 |
| 0x5617fc0 | Reset counters | 937 | 1036 | 1039 |
| Total | | 7484 | 8371 | 8392 |

## Evidence

The [replay](rebuild.py) reads each complete Rust FUNC from a final
ThinLTO object and checks its hash and relocation list against the
[earlier records](../RE-001-node115-foundation-bucket-run/records.json).
It groups the callers by the nearest separate observer Once shim.
Each of the four groups in turn is excluded from the predictors for its
18 shared symbols and literals. At least four other FDEs must independently
agree on every destination. The comparison uses the role of the compiler
operand, including the actual bytes of floating-point constants.

Four further fields per caller vary by region. The ELF relative
relocations yield four locations for `base/src/bucket_guard.rs:118:21`,
41 for `library/std/src/sync/once.rs:219:20` and five candidate vtables
whose two methods refer to the rebuilt observer shims and callbacks.
Ordering the four bucket locations by address and selecting the nearest
table to each, then the nearest Once location to that table, predicts the
three data references. The corresponding four observer lookup functions
in ascending address order predict the fourth field. These ordering
rules are local hypotheses about this link. Their agreement with all
eight callers provides a check on the grouping.

The extra table at `0x644d9f0` has the same methods as `0x644da58`.
It is farther from the recording site and fails at byte 315 of
`0x2c7e0b0`. The [comparison](comparison.json) retains this failure,
all 24 wrong group assignments, and differences after moving each
predicted target by eight bytes. The [tests](../../../tests/test_bucket_references_115.py)
undo all placements to recover the [original compiler
bytes](../RE-001-node115-foundation-bucket-run/rebuilt.hex) and
recheck the peer operands and the data records against the signed ELF.

The [placed output](placed.bin) uses signed destination minus next PC
for 144 GOTPCREL, 64 PC32 and 40 PLT32 fields. Six remaining PLT32
fields are zero and masked. Only the two inlined functions are exact.
The [previous registrations](previous.json) preserve all eight windows.
No new extent, helper, data, unwind or full-component identity is claimed.

## Reproduction

Use the offline cache on Linux x86-64. Both original builds failed
the historical report's exact JSON check. All 31,522 object bytes,
44 FDEs and 779 original destinations agree. Group membership and
prior IDs changed with the registry. The replay authenticates each
current prior ID, compares by address, and retains the historical and
baseline IDs separately. Nine helper names and 71 operand names differ
only in the trailing Rust hash or LLVM suffix. Both spellings are
included. No such normalization applies to the eight Foundation bodies.
The [log](offline.log) includes the failed one-table-per-pair assumption
and the two final offline runs. No captured binary runs.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-001-node115-bucket-references
old=research/work-items/RE-001-node115-foundation-bucket-run
out=work/3906-bucket-ref
mkdir -p "$out"
git show 3b1c4fc0b1852694bdac0c41245b43bbf73f02cd:research/byte-windows.json > "$out/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
for rep in a b; do
    w="$out/repeat-$rep"
    CARGO_TARGET_DIR="$PWD/$w/locks" cargo +1.95.0 build --release --offline --locked -j2 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    CARGO_TARGET_DIR="$PWD/$w/base" cargo +1.95.0 build --release --offline --locked -j2 --manifest-path research/work-items/RE-001-node115-foundation-map-helpers/Cargo.toml --bin map-probe
    bash "$old/build.sh" "$w/replay" "$w/locks/release/deps" "$w/base/release/deps"
    python3 -B "$p/rebuild.py" "$w/replay" "$out/base.json"
done
CARGO_TARGET_DIR="$PWD/$out/repeat-a/base" cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-base/Cargo.toml --test bucket_run
python3 -B -m pytest -q --tb=short tests/test_bucket_references_115.py
unset PYTHONPATH
make doctor verify catalogue-check reproduce
```
