# RE-001 #3906 Foundation | Decode TZif types and validate indicators

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1d3fe79803e1d78f64da98da2e8f4c2a33ca3c16 exposed opaque record slices.
The independent implementation in src/node115-base/src/posix_recurrence.rs
now returns signed east offsets, daylight flags and borrowed designations.
No Cargo or dependency changes.

## Reproduce

From repository root with work/ present

    python3 -B research/work-items/RE-002-node115-posix-recurrence/tzif-types/check.py
    python3 -B research/work-items/RE-002-node115-posix-recurrence/zone-text/check.py
    cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml --test posix_recurrence

## Evidence

Change types: non-ui
Proof of change: ELF VA 0x161e922 checks the fifth byte against two, then the sixth against the pool size. Stride six and bswap at 0x161e95b establish the offset layout. The NUL scan at 0x161e980 precedes the call at 0x161e9c9 to 0x1626220. Signed negation overflow excludes only the minimum i32. The null name path stores an absent designation. Otherwise unsigned length minus three must be at most four. Digit, folded letter and sign tests start at 0x162625e. Indicator iteration at 0x161eb80 defaults a missing standard byte to zero and missing universal equality to false. Only standard zero with universal one fails.
Runtime logs: offline.log records tool versions, hashes, actual instruction bytes, FDE extents, raw differing positions and registered relocation masks. tests.log retains the focused test result.
Test results: Both optimization levels agreed on 150,016 files each, including 82,308 rejects and 67,708 accepted records. Two vendor windows agreed outside relocation fields and all 30 operand changes failed. Nine focused tests passed. Shared POSIX abbreviation replay had zero mismatches in 33,668 comparisons per build.

## Implementation and limits

The shared transition-text harness compiles the vendored Chrono 0.4.38
parser and reconstruction offline. For synthetic single-type v1 files compare
acceptance and equality of the type returned at epoch, including its name.
Sweep all indicator pairs, DST/index pairs, individual missing tables,
byte substitutions through length ten and offsets at index 255.
The Rust test also covers two rows with suffix sharing and an invalid later
pair. This compares semantics and existing vendor windows only. No new byte
registration, error ABI, relocation closure or gate claim. Next test transition
order, type bounds and selection at exact UTC boundaries.
