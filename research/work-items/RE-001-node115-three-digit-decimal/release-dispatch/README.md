# RE-001 #3906 Foundation — ordinary copy release dispatch

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5bd06cf6ec40dcde29dd57688e24e324adb0bb8d stopped at a release
boolean. Independent Rust in src/node115-three-digit-decimal/lib.rs
(now SHA-256 1cc6929827dbbd3cd74709a069499bcc2226c9185f428fdde465bc3deb48338f)
projects callback effects and connects fresh copies to rejected values.
No dependency or lock changes.

## Reproduce

Linux x86-64, repository root, tool versions and static output in raw.txt.
Only independent Rust runs.

    d=research/work-items/RE-001-node115-three-digit-decimal
    for s in release-dispatch ordinary-name standard-name ordinary-value pseudo-dispatch method-transfer; do
        bash "$d/$s/replay.sh" >"work/$s.log" && diff -u "$d/$s/raw.txt" "work/$s.log" || exit 1
    done
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

Linked ELF VAs. raw.txt records FDEs, RELATIVE addends, producer and
rejection sites and complete callbacks. At 0x2e517fb the allocation
low bit selects 0x64040e8 (even) or 0x64040c0 (odd). On value error
0x1798719 skips a zero table, otherwise 0x1798731 passes owner slot,
data and length to table +32. See ../ordinary-value for descriptor moves.
Both fresh owners have bit zero set. 0x161c4c0 clears it on this path,
0x161c3f0 preserves it. SUB wraps, ADD carry precedes sign rejection.
Both tail calls use 0x64df4a0 resolving to 0x635de30 with EDX zero.

An even owner instead leads to locked decrement at +16. Nonzero returns.
Zero reloads the count and checks size at +8 before calling with payload
at +0, then the owner itself with size 24. Shared storage and release
are inferred roles. Fresh name rejection cannot enter this shared path.

## Implementation and comparison

check.rs reads the mask, control size and table addresses extracted by
replay.sh. A widened sum checks both flags. All 1152 synthetic transitions
passed including wrapping offsets, count zero, sign and carry boundaries.
60 caller cases passed (8 releases) including standard, invalid and custom
names. Both altered operands produced mismatches in raw.txt. Five earlier
logs reproduced before and after, four crate tests passed.

Single snapshot only. No race, allocator, unwind or error helper execution.
No compiled comparison, masks, registration or gate claim. Existing bytes 1.11.1 windows
node115-thinlto-161c3f0 and node115-thinlto-161c4c0 already cover these
bodies. Next trace the caller at 0x177bde5 into this projection.
