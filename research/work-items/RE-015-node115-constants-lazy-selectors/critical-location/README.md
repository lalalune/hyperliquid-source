# RE-015 #3909 | Which names enable the extra critical-message count?

Global configuration, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base 347aadbdbf2c9ba414426418d0f72989f0eaf642. Rechecked on
3ad61a3171d173378547b6bb3a32ce5fe5e87141. ELF VAs below.

## Evidence

The [earlier accounting trace](../../RE-001-node115-critical-message-repeat-throttle/downstream/)
leaves the conditional table at +0x160 open. The [parent xrefs](../xrefs.json)
place a load of 0x64e0918 at 0x150a1c6 inside 0x1509b70..0x150acf5.
[Selected instructions and relocations](static.log) extend that trace.

* In the [caller](../../RE-001-node115-critical-message-repeat-throttle/caller.gnu.txt)
  0x1544a43 passes the first flag in R8B. R9B carries a combined flag.
  The [handler](../../RE-001-node115-critical-message-repeat-throttle/handler.gnu.txt)
  saves R8D through EBP at 0x1509b84 and stack +0x18 at 0x1509dbe.
  At 0x1509fa0..0x1509fa8 BPL receives its low byte XOR 1.
  DL reloads the [ignore result](../../RE-001-node115-critical-message-repeat-throttle/ignore-match/)
  from stack +0xe at 0x150a079 or 0x150a17a. After the +0x120 table
  update, OR/JNE at 0x150a1b8 skips the config load unless first is
  one and the ignore result zero.
* GOT 0x64e0918 points at 0x64f06c0. Both the ready path and normal
  return from Once via 0x64df9f0 read byte +0x48. Both enforce unsigned
  tag <= 18 before BT on 0x4e221. This excludes high aliases such as
  tag 32. Seven of 79 names reach 0x150a208, listed in static.log.
  The missing-file default NvTestnet (33) skips this lookup.
* At 0x150a208 the arguments include owner +0x160 and the location
  from stack +0x1e0. Helper 0x1554dc0 reads pointer, length and dword
  +0x10 and compares that dword and length at 0x1554f9c/0x1554fa5.
  Hit and insertion converge at 0x150a369 on a saturating qword increment
  at row end minus 32 and a 12-byte sample store. This supports the
  per-location count interpretation. No alert delivery is inferred.

## Offline checks

[Integration test](../../../../src/global-constants/tests/critical_location.rs)
reconstructs this consumer using the production LazyLock and matches_bitmask.
Each of 79 names and the default gets a fresh child with private HOME.
Three bypass cases precede creation of the config, then all four Boolean
pairs run with the cell ready. [Before](before.log) shows zero baseline
matches for the filter and three separate failing mutations of the test
consumer. Change 18 to 17, clear bit zero, or evaluate the name predicate
before both flags. Each exits 101 with the focused command below.
[After](after.log) retains test summaries and versions. Default mode has
an existing unused import warning. Logs omit build paths and symbols.

[Blocker](blocker.log) records a discarded attempt to add the selector
to aws_name.rs and static_config.rs. That changed the pinned CGU inputs.
The identity packet requires a 1.95.0 rebuild to replace them. Keeping
the external consumer in the integration test preserves those sources.
The final 11 Python checks passed. No production handler wiring, captured
execution, byte comparison or gate change. Next trace readers of +0x160
to determine when this count is consumed.

From the repository root after make index fde-index, run in Bash.

```bash
set -e
n=artifacts/node/115/hl-node
sha256sum "$n"
objdump --version | head -1
grep -E '^0x(1509b70|1544990|1554dc0)' work/index/node-115-fde.tsv
readelf -rW "$n" | grep -E '^0{9}(64e0918|64df9f0|64e0af8|64f06c0) '
for pair in '150a1b8 150a20d' '150aa23 150aa6b' '150a369 150a39b'; do
  set -- $pair
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed -n '/^ 1/{s/ <.*//;s/ *$//;p;}'
done
python3 -B - <<'PY'
from tests.test_global_constants_115 import TestGlobalConstants115 as T, TARGET_SHA256, _read_name_table
T.setUpClass()
assert T.digest == TARGET_SHA256
names = _read_name_table(T.data, T.secs, T.rela, 0x6410ce8, 79)
assert names == _read_name_table(T.data, T.secs, T.rela, 0x63f8788, 79)
limit = T.data[0x150a1de-0x1000]
assert limit == T.data[0x150aa5f-0x1000]
mask = int.from_bytes(T.data[0x150a1e6-0x1000:0x150a1ea-0x1000], 'little')
print(limit, hex(mask), [(i,n) for i,n in enumerate(names) if i <= limit and mask & (1 << i)])
PY
export CARGO_TARGET_DIR="$PWD/work/gc-target"
m=src/global-constants/Cargo.toml
cargo +stable test --locked --offline --manifest-path "$m" critical_location
cargo +stable test --locked --offline --manifest-path "$m" --test critical_location
cargo +stable test --locked --offline --manifest-path "$m"
cargo +stable test --locked --offline --manifest-path "$m" --features node-json
python3 -B -m unittest tests.test_global_constants_115 tests.test_constants_crate_identity_115
```
