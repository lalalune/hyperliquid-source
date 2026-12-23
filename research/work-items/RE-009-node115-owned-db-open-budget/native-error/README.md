# RE-009 #3910 · Native error ownership at both DB open calls

Storage, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base db0a4f3333bf2f4371765f93874f0d0b1e678523. Independent MIT Rust in
src/node115-owned-db-open/lib.rs, existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: open_database passed opaque errors through, leaving
decoding and lifetime to the caller. PreparedFamilies::open_native now
consumes an error owner inside either callback adapter, before any handle
validation or descriptor cleanup. The owner supplies the free effect.

ELF VAs in offline.log. Plain 0x3d5f2c3 and named 0x3d5f652 pass cleared
error slots at rsp+96 and rsp+320. Null skips conversion. Both non-null
branches use strlen then 0x141ca00 (catalogue node115-thinlto-141ca00,
565-byte alloc String::from_utf8_lossy exact body checked by digest).
The borrowed case copies length bytes with memcpy or uses empty pointer
1. Owned results skip copying. Calls at 0x3d5fdb0 and 0x3d5fbec free the
original pointer before returning a tagged error with string words at
+8/+16/+24. The named branch bypasses handle scanning even with a zero
handle. This implies into_owned and immediate owner destruction.

Test results: 131088/131088 per build, both routes for all byte pairs
with NUL and trailing data, plus eight wider UTF-8 boundary controls.
Python replacement decoding after first NUL supplies the independent
oracle. Probe checks one borrow then one drop before option release.
Twelve mutated call displacements rejected. Cargo 18, Python 15 and
18 prior replays passed.

Runtime logs: offline.log and tests.log. No node execution, native free,
allocator identity, exceptional conversion behavior or complete caller
match claimed. No new registration or gate. Next check the lifetime of
partial maps when insertion unwinds.

## Reproduce

From repository root with work/index, Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0. Only offline Rust probes execute.

```sh
set -eo pipefail
p=research/work-items/RE-009-node115-owned-db-open-budget
python3 "$p/native-error/replay.py" | diff - "$p/native-error/offline.log"
```

Repeat the Cargo, unittest and replay loop in directory-unwind/README.md
including directory-unwind itself in the loop.
