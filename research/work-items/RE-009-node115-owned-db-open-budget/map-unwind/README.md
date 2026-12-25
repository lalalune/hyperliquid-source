# RE-009 #3910 · Partial family map lifetime on insertion unwind

Storage, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6c07d18afdf60e6e6976350c6d0d39618ef94352. Independent Rust in
src/node115-owned-db-open/family.rs with the existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: The map previously belonged to the inner collector.
An unwind lost its keys before option destruction. open_with_families
now owns the partial tree outside Pending. Only completed collection
moves it to the result. Standalone map_families still borrows descriptors.

ELF VAs in offline.log. The call-site table at 0x306074 distinguishes
three cases inside the complete FDE at 0x3d5ed10.

- Native open 0x3d5f652 is in a row with zero landing offset.
- Error conversion 0x3d5f679 lands at 0x3d6025d with BL cleared.
  Options at rsp+64 are released before handles at rsp+24.
- Insert 0x3d5f7a2 passes the tree at rsp+288 and lands at 0x3d5ffff.
  BL becomes one. Nonempty handle storage is released at 0x3d6002e
  before option storage at 0x3d60281. OR at 0x3d60292 skips the second
  handle release. Both cleanup routes then release the pointer array
  at rsp+16, CString vector, descriptors and map in that order. The
  latter two calls are 0x3d602ce and 0x3d602de. Path release precedes
  retained cleanup at 0x3d60308. See family-call for table arguments,
  descriptor-unwind for descriptor layout and family-map for insertion.
  The map destructor digest matches catalogue node115-coll-w12-3932b60.

## Implementation and comparison

A temporary source copy injects panic immediately before the selected
insert. This tests the caller's existing prefix only. The target LSDA
establishes cleanup order, without asserting that the native library or
the insertion helper actually panics. No hook enters the crate.

The synthetic single-threaded allocator counts outstanding 997-byte
key clones. Originals reserve 1017 bytes and C strings need 998. The
probe checks a zero baseline during open and zero after unwind. It
watches the three actual table pointers and records release order 123
(handles, options, names). Each option event reports its one-based
ordinal, live key count and table order. Expected count is the smaller
of prefix length and distinct name limit, including duplicate updates.

Test results: opt levels 0 and 3 each failed 192/195 cases on the base
and passed 195/195 after the change. Prefix lengths 0..64 crossed with
periods 1, 7 and 70. Nine instruction mutations rejected. Tests of the
unmodified build include successful collection and native errors.

Runtime logs: before.log, offline.log and tests.log. Offline probes only.
No claim for physical node splits, failing key ownership, native exception
propagation, double panic, complete caller bytes or a registration.
No gate requested. Next trace cleanup after non-null DB validation
during conversion of the surviving words into owning wrappers.

## Reproduce

From root with work/index, Linux x86-64, Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0 panic=unwind. Historical comparison
requires the base Git object. The prior directory-unwind replay prints
the changed source digest. Compare all other lines and check its new
digest against the live source separately.

```sh
set -eo pipefail
p=research/work-items/RE-009-node115-owned-db-open-budget
d=$p/map-unwind
python3 "$d/replay.py" --before | sed -n '/^source /,$p' | diff - "$d/before.log"
python3 "$d/replay.py" | diff - "$d/offline.log"
CARGO_TARGET_DIR=work/m-storage/target cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
for i in path-directory default-unwind descriptor-unwind shared-close bulk-ownership iterator-release descriptor-collector default-insertion family-names family-call family-map open-result open-retention cache-control evm-unwind retained-options directory-error-drop native-error; do
  log=offline
  if [[ $i == retained-options ]]; then log=comparison; fi
  python3 "$p/$i/replay.py" | diff - "$p/$i/$log.log"
done
python3 "$p/directory-unwind/replay.py" >work/m-storage/dir-current.log
diff -I '^family.rs ' "$p/directory-unwind/offline.log" work/m-storage/dir-current.log
grep -Fx "family.rs $(sha256sum src/node115-owned-db-open/family.rs | cut -d' ' -f1)" work/m-storage/dir-current.log
```
