# RE-001 #3906 Foundation signed clock shift

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5b0a2508d7fa277614d0b567f44ec5252151d10a. Independent MIT Rust
in src/node115-date-time-display/src/clock_shift.rs.

Change types: non-ui

Test results: From the repository root with work/ present run
`python3 research/work-items/RE-012-date-time-display-115/clock-shift/replay.py`.
Linux x86-64, Python 3, GNU binutils and rustc 1.95.0, edition 2024,
-O -C overflow-checks=yes. Direct no_std build, two identical objects.
Only the new check program runs. Static node input.

Proof of change: The writer previously had no independent signed shift
for its two clock words. Calls at 0x2ae6e04 and 0x2cb2604 use 0x64e0f78.
The complete ELF VA FDE [0x162a9a0,0x162ab02) treats the fractional
word as signed. Negative durations with positive residue first move
one second into the fraction. For a leap word and zero adjusted seconds,
a sum below two billion stays in the extended second. A backwards
whole-second step instead starts from the following second. The ordinary
path returns a nonnegative time of day and a signed multiple of 86400.
The signed remainder correction uses the sign bit. No validation of
caller clock invariants inferred.

Runtime logs: [offline.log](offline.log) contains raw comparison, disassembly,
relocation records and test counts. One FDE, zero raw matches (306/354),
one placed match, zero unmatched. Six PC32 location references and six
GOTPCREL overflow calls resolved, no masks. All 354 one-bit position
controls rejected. 345600 caller shifts, 512 wide-integer sums, six
leap cases and four checked failures passed, including a malformed
signed fractional word. The Location records differ, and panic helpers,
unwinding and original types remain outside scope. Existing vendor
window node115-ovf-vendor-162a9a0 already covers these bytes. No new
registration or gate. Next bind these calls to the date carry and
determine which timestamp the failure path renders.
