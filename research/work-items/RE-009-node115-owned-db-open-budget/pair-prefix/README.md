# RE-009 #3910 · Which family handles are destroyed during conversion?

Storage, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6fad77c1b72ae79a90fac23c7db537407869ece5. Independent Rust
probe.rs exercises src/node115-owned-db-open/family.rs. Unchanged lockfile.

## Evidence

Change types: non-ui

Proof of change: Earlier bulk-ownership identified two similar vector
destructors. The LSDA rows now distinguish their effects. Addresses
below are ELF VAs. See offline.log for the complete five FDEs, raw
call-site tables and linked comparisons.

- At 0x5c41791 the address of the vector length at rsp+16 enters
  the fold state. Fold loads it into r15 and the count into r12.
  Only the traversal call at 0x5c408d6 has the 0x5c409ac cleanup.
  Storing pair+24 precedes incrementing r12. Both normal exit at
  0x5c40928 and unwind at 0x5c409af publish this count. The latter
  drops the remaining raw iterator via 0x5c410b0 and resumes unwind.
  The later two traversal calls have zero landing offsets.
- The 0x5c417ad call lands at 0x5c41808, skipping the separate
  iterator release used on reserve failure. The call at 0x5c4180e
  passes the initialized vector to 0x5c41650. Thus only completed
  owners are released, in ascending iteration order. The reserve
  landing pad also reaches this call, with initial length zero.
- Sort scratch capacity in pairs is max(min(n,250000),ceil(n/2))
  at 0x5c41340..0x5c41363. Up to 128 pairs use stack space.
  The 0x5c413e8 call lands at 0x5c41428. The stack case skips
  cleanup. Heap scratch has zero length at 0x5c413c5 and passes
  only the buffer pointer and capacity as scratch arguments.
  Thus 0x5c41437 calls 0x5c41140 to free storage without releasing
  any pair, assuming the callee respects the supplied buffer bounds.

## Implementation and comparison

Runtime logs: offline.log and tests.log. Each cleanup is matched to
drop_in_place from the same object as the respective Rust caller,
using the caller's PLT32 reference. The compiler emits a local section
reference in the sorting object. Both bodies match 127/136 bytes raw,
136/136 after placing the three GOTPCREL fields per function.
The slots resolve to 0x5d343c0 and 0x635de30. No masks. The catalogue
already lists these as upper twins. No additional window or gate.

Test results: Two consistent builds. Ten body flips and 14 instruction
mutations rejected. A temporary copy widens visibility of wrap_families
only. Injected stops before each conversion test the inferred prefix
rule, including empty, single and multi-node maps, with success controls.
560/560 traces at each optimization level, 18 Cargo tests passed.
No assertion that the target wrapper panics or that production callers
may violate its non-unwinding contract. The synthetic stop tests owner
order only. No captured execution. Repository verification pending.

## Reproduce

Repository root with work/index, Python 3.12, pyelftools 0.33,
Capstone 5.0.7, binutils 2.42 and rustc 1.95.0. Uses the Rust fixture
and compile flags from ../family-fold/replay.py.

```sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget
python3 $d/pair-prefix/replay.py | diff - $d/pair-prefix/offline.log
python3 $d/family-fold/replay.py | diff - $d/family-fold/offline.log
CARGO_TARGET_DIR=work/m-storage/target cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml 2>&1 | grep -E '^test ' | sort | diff - <(sort $d/pair-prefix/tests.log)
```

The complete caller bodies, native virtual dispatch and whole storage
identity remain open. Next trace ownership of the original pair vector
when the outer tree collector unwinds from sorting.
