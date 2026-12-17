# RE-001 #3906 Foundation parsed clock and timestamp consistency

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
working base 7b3e9f8e92015847dc6f9ea39b602b11074f0fb4.

## Evidence

Change types: non-ui

Proof of change: The [fallback](../epoch-fallback/README.md) previously
required its caller to select eligible errors. Independent MIT
src/node115-date-time-display/src/parsed_stamp.rs now makes this decision,
checks complete timestamps and commits the observed result bytes.
The clock FDE [0x1627d60,0x1627e55) and caller [0x1627e60,0x16284c7)
use ELF VAs. Both target body hashes match the registered Chrono
0.4.38 bodies. See [prior call comparison](../../RE-001-node115-foundation-calendar-parse/README.md).

At input+0x70 through +0x94 five tag/value pairs encode half-day,
hour modulo 12, minute, second and fraction. Both the separate helper
and inlined checks require the first three in order. A fraction at
least one billion fails before the absent second check. Second 60 maps
to 59 plus one billion nanoseconds. With no epoch present, the date
error wins. With an epoch, 0x1627f61 and 0x1627fa4 prioritize range
errors then date conflict before reconstruction. At 0x1628377 the
date is retried and 0x162847d calls the separate clock helper.

On complete inputs 0x1628397..0x1628466 computes days from packed
year and ordinal using a cycle adjustment for nonpositive years.
Rust uses Euclidean leap counts through the preceding year. The
signed offset is subtracted. The compare at 0x1628449 allows a
second candidate one higher only for extended fractions. Failure
writes a zero date and one error byte. Success writes all 12 bytes.

Test results: From root with work/ present run
`python3 research/work-items/RE-012-date-time-display-115/parsed-stamp/replay.py`.
Uses the preceding packet's replay functions, Python 3, Capstone 5,
binutils and rustc 1.95.0 optimized checked direct rlibs, offline
locked node115-base Chrono 0.4.38 (existing bench cfg warning).
Two object builds agree. All 2135544 paired clock and caller
comparisons agree, including 38400 field combinations and four
timestamp checks for each of 524286 years at alternating extreme
offsets. Error tests verify untouched sentinel bytes. Single-bit
second-limit mutations fail authentication in both bodies.

Runtime logs: [offline.log](offline.log) contains raw disassembly,
bindings, hashes and counts. Static target reads and local Rust only.
The test injects Chrono to_naive_date for 0x1627430 on both passes.
This isolates caller behavior. Successful comparisons cover year,
ordinal and clock, excluding packed flag bits. Valid option tags
assumed. No recovered parser ABI, new compiled match, normalization,
registration or progress gate claimed. Next isolate the ordinal and
conflicting month checks inside [0x1627430,0x1627af5).
