# RE-009 #3910 · Native descriptor releases during directory unwind

Storage, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3453be2c6868b409420a498191b2f28b48ab9f51. MIT Rust in
src/node115-owned-db-open/family.rs, unchanged Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: prepare_at previously skipped native release callbacks
if directory creation unwound. The new guard owns original descriptors
until default insertion. prepare_at_with_error keeps typed errors through
formatting and destruction, preserving the old String API by delegation.

Observed ELF VAs in FDE 0x3d5ed10..0x3d6032d, LSDA 0x306074.
See offline.log for bytes, RELATIVE destinations and cleanup rows.

- 0x3d5eee3 sets r13b before directory creation. That call and error
  destruction at 0x3d5ef59 both unwind to 0x3d600ac. Formatting at
  0x3d5ef31 reaches 0x3d6003e, dropping the error at 0x3d60046
  before joining C string cleanup. See directory-error-drop for the
  complete std::io::Error destructor comparison.
- 0x3d602e3 clears the C string head before sized release. At 0x3d60308
  the retained vector drops first. With r13b set the branch at
  0x3d60310 falls through to descriptor drop at 0x3d6031a. See
  descriptor-unwind for both vector bodies. Thus shared counts are
  3+2n at display and payload drop, then 3+n-i for original release
  i starting at one (external, base and n-i+1 remaining originals).

Test results: before.log records 64/64 creation mismatches per build
for 1..64 descriptors. offline.log records zero mismatches across 256
cases per build at opt levels 0 and 3. Stages 0..3 cover creation
panic, display panic, payload destructor panic and ordinary error.
The latter three use std::io::Error with a synthetic payload.
Twelve instruction mutations rejected. tests.log includes Cargo 18,
Python 15 and 17 exact replay comparisons. No gate requested.

Runtime logs: before.log, offline.log and tests.log. Only reconstructed
Rust probes ran. Native release callbacks must not panic. No double
panic, filesystem IO, allocator equivalence, returned buffer ABI
or whole open byte match claimed. Next trace ownership on unwind from
native family open through the family handle map.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, rustc 1.95.0 panic=unwind,
GNU binutils 2.42, from root with work/index. Historical comparison
requires the base Git object. Normal replay uses the working tree.

```sh
set -eo pipefail
p=research/work-items/RE-009-node115-owned-db-open-budget
d=$p/directory-unwind
s=src/node115-owned-db-open
python3 "$d/replay.py" --before | tail -3 | diff - "$d/before.log"
python3 "$d/replay.py" | diff - "$d/offline.log"
CARGO_TARGET_DIR=work/m-storage/target cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
for i in path-directory default-unwind descriptor-unwind shared-close bulk-ownership iterator-release descriptor-collector default-insertion family-names family-call family-map open-result open-retention cache-control evm-unwind retained-options directory-error-drop; do
  log=offline
  if [[ $i == retained-options ]]; then log=comparison; fi
  python3 "$p/$i/replay.py" | diff - "$p/$i/$log.log"
done
```
