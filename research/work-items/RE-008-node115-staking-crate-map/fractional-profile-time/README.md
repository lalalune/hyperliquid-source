# RE-008 #3928 — Which fractional seconds reach the profile deadlines?

Base f5f3b9ca156c1a159a925c81c68bdb23abcba802.
Staking, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent Rust in src/node115-staking/src/validator_lifecycle.rs and
tests/supplied_cooldown.rs, existing locked crate, source in this commit.

## Reproduce

From repository root set d=research/work-items/RE-008-node115-staking-crate-map/fractional-profile-time
and run `bash "$d/replay.sh"` and `bash "$d/control.sh"`.
Only reconstructed Rust tests execute. offline.log includes tool versions,
ELF VA ranges, FDEs, raw disassembly, comparison and test results.

## Evidence

Both 0x3c3d480 profile decisions load binary64 seconds into xmm0
(state+0x348 local, +0x340 global). The calls at 0x3c3eb71 and
0x3c3ebe4 resolve via 0x64e7e88 to 0x3d66200. Its 0x3d66219 call
resolves via 0x64e0f70 to 0x15ed960. The caller multiplies RAX by
10^9, adds EDX and caps the wide sum at signed 64-bit maximum.

The converter uses exponent boundaries 992, 1023, 1075 and 1087.
Below one second the high product at 0x15edaaa supplies the integer
nanos. Bit 31 and the low remainder decide rounding with parity at
0x15edacd. Above one second the analogous bit is 51 at 0x15edb24.
Both carry a billion into seconds. Thus 1/1024 s gives 976562.5 ns
rounded down and 3/1024 gives 2929687.5 rounded up, also with a
whole second added. The error path scales by 10^6 and calls through
0x64e1890 to 0x63efe40 (signed half adjustment and truncation).
Nonfinite results become zero. Finite outliers clamp before conversion
and split by 10^6, multiplying the remainder by 1000.

## Implementation and comparison

set_profile_cooldowns imports both values into whole seconds and nanosecond
remainders. Before this change only whole seconds were expressible.
Discarding the remainder reproduces premature acceptance instead of 0x135
(control.log). 66 tests pass including both clocks, one ns early, equality,
day rollover, exceptional floats and carry from below one and two seconds.

Two identical optimized rustc 1.95.0 objects from the exact helper with
export annotation and import only. One complete FUNC versus one full FDE
[0x15ed960,0x15edb81), 0 raw-equal bodies (521/545 bytes), 1 resolved
match (545/545), 0 unmatched. No masks. compare.py applies only ET_REL
PC32 offsets 0x13, 0x55, 0x67, 0x83, 0xa4 and GOTPCREL 0x19 to a scratch
comparison copy. It checks all four distinct constant payloads and all
four indirect call edges via RELATIVE records. Flips in entry, call
displacement and return are rejected. The round implementation is inspected
but not independently rebuilt. Earlier exploratory fallback forms measured
501, 526, 525 and 549 bytes before retaining the explicit range check.

Already registered under node115-fp-foundation-cadence-15ed960. Do not
double count. This establishes the staking use and independent helper
identity, without claiming matching crate layout, import wiring, whole
caller or full gates. Next compare the complete 0x3d66200 date-add wrapper.
