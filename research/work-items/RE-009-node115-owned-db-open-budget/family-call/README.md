# RE-009 storage #3910 · Named family call and handle validation

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 653510b78f120cfaf9b0e1801bc498b02add9d3b. Independent MIT Rust
in src/node115-owned-db-open/family.rs with existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: Previously prepared descriptors could produce C strings
but could not supply open arguments or validate outputs. call_families
connects c_names to a synchronous callback. Plain signals the separate
empty route proven in default-insertion. Native addresses use opaque
usize words. Path and base options are implicit callback inputs.

At ELF VA 0x3d5f222 the caller loads the name vector. Scalar, packed and
unrolled gathers all select +0 per 16 bytes for names and +32 per 64
bytes for options. Both packed routes require more than 16 entries and
nonoverlap. The handle table has descriptor count times eight bytes,
cleared by memset at 0x3d5f475. At 0x3d5f652 EDX carries the low count
word, RCX names, R8 options, R9 handles and the stack a pointer to a
cleared error slot. The relative relocation at 0x64e96d0 resolves to
0x5d39590. This callee sign extends EDX, iterates both arrays in
eight-byte steps and writes wrapper pointers through saved R9 at
0x5d3979e. See RE-009-node115-open-family-cleanup for attribution.

0x3d5f663 enters the handle check only on a null error pointer. The
first zero slot goes to 0x3d5f9e2. The replay reconstructs its 43-byte
message from three overlapping loads and stores. Collected represents
the point at 0x3d5f6f4 before building the family map. A database
word here has not yet passed the later null database check.

Test results: 1982/1982 twice, covering counts 0 through 35, 63, 64,
65 and 129 with each single missing slot or none, with and without
native error. The empty case skips the callback. Probe outputs include
each actual C string, option and initial handle. The static oracle
projects synthetic records through the decoded offsets and steps.
Six operand corruptions rejected. Cargo 18/18. Earlier family-names,
descriptor-collector and default-insertion logs reproduced unchanged.

Runtime logs: offline.log includes FDE hashes and selected instruction
bytes for both bodies, decoded slots and input/output digests. See
tests.log for Cargo. Run at repository root with work/index, Python 3,
Capstone, GNU binutils and rustc 1.95.0.

```sh
p=research/work-items/RE-009-node115-owned-db-open-budget/family-call
python3 "$p/replay.py" | diff - "$p/offline.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
```

Static analysis and synthetic Rust only. No real DB, captured process,
native error conversion, native resource disposal or oversized counts
tested. Injected missing handles test a caller guard without claiming
the callee produces them. The selected EVM caller uses plain open.
No new compiled window, masks, registration or gate requested. Next
trace duplicate keys during handle map insertion and the DB null check.
