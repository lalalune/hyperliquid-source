# RE-001 #3906 Foundation checked timestamp subtraction

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at working base 35a61ecce9c81e5c1b7c2f7153e386467834b643.

Change types: non-ui

Proof of change: Previously separate date and clock operations now
compose in independent MIT src/node115-date-time-display/src/stamp_subtract.rs.
The full ELF FDE [0x162a160,0x162a284) receives output RDI, input RSI,
floor seconds RDX and residue ECX. A nonzero residue complements against
one billion and subtracts an additional second. Both negations trap on
MIN. The call at 0x162a1b0 uses input+4 and resolves to the
[clock shift](../clock-shift/README.md). Its displacement at rsp+8 is
checked against MIN and two unsigned intervals before conversion.
The first bounds absolute seconds by floor(i64::MAX/1000). The second
admits precisely the seconds whose truncated day quotient fits i32.
For whole days the reciprocal has positive error below one unit even
at magnitude 2^31 days. Arithmetic floor plus the negative sign correction
gives the signed day count in the low word. The call at 0x162a223 uses
the [signed date](../signed-days/README.md). A failed range or zero
date writes only four bytes at 0x162a23a. Success writes all twelve.

Caller FDE [0x1627e60,0x16284c7) examined through 0x162821e.
At 0x16281fb the arguments are rsp+24, rsp+8, one second and zero
fraction. A zero first word branches away before the two copy loads.
The replay binds all five helper calls and this caller via RELATIVE
records. Initial analysis guessed the wrong negation panic slot.
RIP decoding resolves both to 0x64e00c0 pointing at 0x1681de0.

Test results: Run from root with work/ present
`python3 research/work-items/RE-012-date-time-display-115/stamp-subtract/replay.py`.
Python 3, Capstone 5.0.7, binutils 2.42 and rustc 1.95.0 optimized
checked edition 2024 direct rlibs. Two object builds agree. A linear
i128 nanosecond oracle with an expanded target calendar tests five
transitions per day over 400 years and 28 range cases at the two
calendar limits. All 730513 agree including sentinel preservation.
Three extended fractions, two MIN traps, mutated flag rejection and
both sides of each target range guard pass.

Runtime logs: [offline.log](offline.log) contains raw instructions,
calendar tables, bindings and source hashes. Offline Rust only.
Scope assumes valid residue and clock fields. No panic text, compiled
identity or surrounding parser equivalence claimed. No new registration
or gate requested. Next trace the branch selecting the one-second
correction and its failure handling at 0x16284ae.
