# RE-009 storage #3910 · Plain and named database result ownership

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 95fea69263b00abce0f4dd77e26c915d035156d5. Independent MIT Rust
in src/node115-owned-db-open/family.rs, unchanged Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: The previous map result admitted zero DB words and
left plain dispatch and descriptor ownership to the caller. The consuming
open_database now joins those paths after directory and path validation.
It passes native errors through, releases descriptor options, rejects
null databases and returns owned path bytes and retained records on success.

ELF VAs in the 0x3d5ed10 FDE show the following.

- At 0x3d5f0af an empty list selects 0x3d5f2a8. Plain open uses
  0x64e6f90 resolving to 0x5d33cb0. Its cleared error slot is tested
  first. If still clear, 0x3d5f334 jumps to the shared RAX test.
- Named open saves RAX at stack +0x178 after the error check. See
  family-call and family-map for validation and key replacement.
  Both the collected and error loops (0x3d5f8a0 and 0x3d5fcf0) free
  allocated names, pass descriptor +32 to 0x5d35930 via 0x64e4fb8,
  then call 0x3d92480 on the retained fields before advancing 64 bytes.
  This includes any appended default. Native destruction is represented
  by a non-unwinding callback, separate from Rust owner release.
- 0x3d5f8fe reloads the DB. Null at 0x3d5f906 selects a 30-byte message
  reconstructed from overlapping loads at 0x3d5f959 and 0x3d5f964.
  Error niche 0x8000000000000000 precedes map cleanup via 0x3905a40
  and the retained release loop at 0x3d5efa0 (32-byte stride).
- Success copies the path from saved RDX for RCX bytes (empty uses
  pointer 1), calls 0x5c409d0 and writes path at +0, retained at +24,
  DB at +48 and family collection at +56. The Rust fields are logical.
  0x5c409d0 calls 0x5c416e0, which reserves 32 bytes per entry and
  calls 0x5c40870. After each 0x5c40d00 iterator step, 0x5c40905 reads
  the same node+0x110+8*index slot written by insert and 0x5c4091b
  stores that word unchanged after the 24-byte key. Preservation through
  subsequent sorting and bulk tree construction remains inferred.

Test results: 3312/3312 exact probe outputs twice, nine mutated operands
rejected. Counts 0,1,2,5,6,12,33 cross explicit and appended defaults,
duplicates, each single missing handle or none, native errors, DB words
0,1,usize::MAX and path lengths 0,1,31,257. The synthetic owner has
one external reference, n descriptor and n+1 retained references before
the loop. The probe observes counts at every release, after success and
after dropping the result, and overwrites the source path before reading
the copy. The static oracle uses the decoded stride and diagnostic plus
the earlier retained and family-call rules. Cargo 18/18.

Runtime logs: offline.log and tests.log. Repository root with work/index,
Python 3.12.3, Capstone 5.0.7, binutils 2.42, rustc 1.95.0.

```sh
p=research/work-items/RE-009-node115-owned-db-open-budget/open-result
python3 "$p/replay.py" | diff - "$p/offline.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
```

Static analysis and synthetic Rust only. No real database, native error
decoding, panic cleanup, allocation failure or actual native handle drops
tested. No byte comparison, masks, registration or gate requested.
Next trace the 0x5c3f1b0 bulk builder and final wrapper ownership.
