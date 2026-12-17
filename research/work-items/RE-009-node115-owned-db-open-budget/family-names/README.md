# RE-009 storage #3910 · Family names and prefix unwind

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f532e3b17810b9fc8a70271cb81c02f0250eeaf0. Independent MIT Rust
in src/node115-owned-db-open/family.rs with existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: PreparedFamilies previously stopped after default
insertion. c_names now borrows those descriptors and owns the converted
names. The nonempty route at ELF VA 0x3d5f21d passes a descriptor range
to 0x3dd6870. The collector reserves one 16-byte slot per 64 input bytes.
0x37bf120 loads pointer and length at +48/+56. Its indirect call via
0x64df718 resolves to 0x141e960, which copies the bytes with one spare
byte and searches for zero. Success goes through 0x141e170 to append
the terminator and returns the high-bit sentinel. Subtracting that
sentinel from zero overflows, bypassing JNO. Other results include
the offending offset at +24. The unwrap diagnostic references
rocksdb/src/db.rs line 629 column 60.

The call-site tables distinguish constructor unwind from unwrap unwind.
The latter releases the error allocation before joining 0x37bf21a.
RBP decrements only after a successful pair store. Subtracting it from
the initial length publishes the completed prefix before resume.
0x3dd6933 sends the vector to 0x3d93cf0 which clears byte zero and
releases each name in forward order, then releases capacity times 16.
See offline.log for complete helper bytes, selected caller, FDE hashes,
LSDA records and resolved slots.

Test results: 3294/3294 at each of opt-level 0 and 3. Synthetic UTF-8
success and every first NUL position at twelve lengths, including
multiple NULs, crossed with prefix lengths 0 through 8. The Python
oracle uses the aligned target word test and scalar tail. Rust checks
independent ownership, terminated contents and panic offset. A probe
allocator observes releases by distinct prefix sizes and a suffix
sentinel during unwind. Five operand corruptions rejected. Cargo 18/18.

Runtime logs: offline.log and tests.log. From repository root with
work/index, Python 3, Capstone, GNU binutils and rustc 1.95.0 run

```sh
p=research/work-items/RE-009-node115-owned-db-open-budget/family-names
python3 "$p/replay.py" | diff - "$p/offline.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
```

Static analysis and synthetic Rust only. No captured execution, OOM
tests, unaligned fast-path simulation or panic ABI claim. The probe
does not read freed memory or test the clearing store dynamically.
Existing dependency registrations cover collector, loop and cleanup.
No new compiled identity, masks or gate requested. Next trace both
pointer tables into the native open call.
