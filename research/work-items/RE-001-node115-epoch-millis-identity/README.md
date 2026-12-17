RE-001 #3906 Foundation: epoch-millisecond reads, byte identity

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in `src/node115-base`: `time::unix_millis`, which already
existed, and `bucket_guard::BucketGuard::restart`, which is new. Both are built
against the vendored chrono 0.4.38 already used by that crate.

Change types: non-ui

Test results: from the repository root, with `work/` writable, run
`python3 research/work-items/RE-001-node115-epoch-millis-identity/replay.py`.
It needs Linux x86-64, Python 3, GNU binutils, rustc/cargo 1.95.0 and the
offline dependency cache of the crate. It builds `node115-base` with
`cargo rustc --release --offline --lib`, `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true`
and `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1`, then extracts each function
section from the emitted object. Behaviour:
`cargo test --offline --test bucket_restart` in `src/node115-base`, 3 passed.
Only local Rust runs. The node is read statically.

Observations, all reproduced in offline.log:

- FDE 0x1567990..0x1567a38, 168 bytes, GOT slot 0x64e1268, 59 call-through-GOT
  sites: `node115_base::time::unix_millis`.
- FDE 0x3d4f3e0..0x3d4f488, 168 bytes, GOT slot 0x64e8100, sites 0x2d3a8bd,
  0x5a21c4e, 0x5a2260e: the same body, second copy.
- FDE 0x469b7e0..0x469b8b9, 217 bytes, GOT slot 0x64e6b70, sites 0x28d33f3,
  0x53924bb, 0x539d2db: `BucketGuard::restart`.
- All 553 target bytes are raw-equal to the rebuilt sections. There are no
  relocations in either source section and no normalization masks. All
  single-bit source mutations, 1344 + 1344 + 1736, are rejected.
- The three functions are leaves. Each reads the three 32-bit words of a chrono
  `NaiveDateTime`: packed year/ordinal/flags, seconds of day and fraction. It
  computes `and_utc` then `timestamp_millis` and clamps the result at zero.
  `restart` then divides by a caller-supplied divisor with no zero test,
  storing the quotient at offset 8 before the divisor at offset 0.
- Negative result: the same Rust built without overflow checks gives 168
  bytes with a different schedule, and only 112 of those bytes are equal.
  With overflow checks but a release-default chrono it gives 171 and
  215 bytes. Overflow checks must be on for chrono as well; LLVM proves every
  intermediate in range and drops the panic paths. A whole-struct
  assignment instead of two field stores gives a 217-byte body with the
  stores reversed, 207 of 217 bytes equal.

Inferences:

- The divisor is a `NonZeroU64`, because Rust would otherwise emit a
  divide-by-zero panic. The two-u64 layout, period then quotient, matches the
  existing `BucketGuard` fields `bucket_millis` and `last_bucket`. RE-010
  places the 0x28d33f3 caller on the global-action clock reset with a
  1..172,800 s limit. The original type and method names are not recovered.
  The names here are descriptive.
- 0x3d4f3e0 is a second instantiation of the same function in another
  codegen unit, reached through its own GOT slot.

Registration: 0x1567990 is already registered as
node115-fp-foundation-time-unix-millis by RE-001-node115-foundation-utc-time;
this replay rechecks it. The two new windows, 0x3d4f3e0..0x3d4f488 and
0x469b7e0..0x469b8b9 (385 bytes), are registered in
research/byte-windows/fp-foundation.json as node115-fp-foundation-epoch-millis-3d4f3e0
and node115-fp-foundation-epoch-millis-469b7e0 (source offsets 0 and 168 into
bodies.bin), with evidence_sha256 pins for bodies.bin and windows.json in
research/byte-windows.json. offline.log is the replay output on the committed
tree; Rust symbol hashes change with unrelated edits to src/node115-base, the
body bytes and digests do not.

Unknowns and limits: these are FDE-bounded leaf bodies only. Callers, the
original crate and module paths, the GOT/relocation records and their build
reproduction, unwind-record bytes and the chrono crate windows remain
outside this packet. No gate changes.
