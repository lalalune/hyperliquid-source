# RE-009 #3910 · Path conversion and directory errors before family open

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a2ef757ae304539d957f1dc4092b49bb8590fa91. Independent MIT Rust
in src/node115-owned-db-open/family.rs with existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: The previous prepare entry assumed a checked directory.
PreparedFamilies::prepare_at now collects retained owners, converts the
native path, requests directory setup on the original bytes and only then
enters default insertion. It returns the C string for the existing open
callbacks. The probe exercises both callbacks and original path retention.

Observed ELF VAs in open FDE 0x3d5ed10..0x3d6032d and callees follow.
See offline.log for instruction bytes, FDE hashes and ten RELATIVE edges.

- RDX and RCX are saved together at stack +408 and separately at +312
  and r15. Collection at 0x3d5ee82 precedes 0x3d5ee94 to 0x457d4d0.
  This to_cpath instantiation (see RE-009-i3910-rocksdb-crate-census)
  calls 0x141ca00 then 0x141e960. Stores at 0x141cacf and 0x141cad5
  form EF BF BD. The zero scan and index store at 0x141eaab agree
  with a NUL error after lossy conversion. The formatter at 0x141ed40
  uses 0x44b69c inside the path error at 0x432965.
- The signed overflow test on negation selects C string success for
  the high-bit-only word. The directory call via 0x64e0940 receives
  the original slice and fields 511 and 1, interpreted as Unix mode
  and recursive flag. Nonzero return formats 0x44d94f. The C string
  pointer at stack +8 instead reaches RSI at both 0x3d5f2c3 and
  0x3d5f652, resolving to 0x5d33cb0 and 0x5d39590.
- Both errors set the high-bit result tag. The loops at 0x3d5efa0
  and 0x3d5efe0 drop retained copies first in steps of 32. On directory
  failure r13b=1 enables the same descriptor loop as path failure.
  It drops name storage if allocated, calls 0x5d35930 for +32 then
  0x3d92480 for the record, advancing 64. Thus at one-based release
  i of n originals the shared reference count is 2+n-i+1 including
  the external reference and base. Compare the later default-unwind
  packet where copies survive longer.

Test results: 563 fixtures times six descriptor counts, 3,378/3,378 at
each of two optimization levels. Python UTF-8 replacement is the
independent model for the inferred conversion. The replay extracts
all three diagnostic templates directly. Includes all first bytes,
truncated and invalid UTF-8, repeated zeros, boundary lengths, directory
errors and successful plain/named paths. Ten instruction mutations
rejected. Cargo 18, Python 15 and 15 previous replays passed.

Runtime logs: offline.log and tests.log. Only reconstructed Rust ran.
No actual directory creation, IO error rendering, native resource
allocation, callback unwind, compiled byte match, mask or gate claimed.
Next check the directory error payload destructor at 0x3d57fc0.

## Reproduce

From root with work/index, Linux x86-64, Python 3.12, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0.

```sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget
s=src/node115-owned-db-open
python3 "$d/path-directory/replay.py" | diff - "$d/path-directory/offline.log"
CARGO_TARGET_DIR=work/m-storage/target cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
for i in default-unwind descriptor-unwind shared-close bulk-ownership iterator-release descriptor-collector default-insertion family-names family-call family-map open-result open-retention cache-control evm-unwind retained-options; do
  log=offline
  if [[ $i == retained-options ]]; then log=comparison; fi
  python3 "$d/$i/replay.py" | diff - "$d/$i/$log.log"
done
```
