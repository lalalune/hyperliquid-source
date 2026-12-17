# RE-001 #3906 Foundation packed date and timestamp writer

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base deced99b0d84b428922b462becbb12f25383f968. Independent MIT Rust
in src/node115-date-time-display/src/{date_writer,stamp_writer}.rs.
The existing fixed-buffer renderer handles successful validated dates.
These standalone no_std libraries compose the sibling clock_writer with
raw date extraction and a fallible writer. The split is for comparison
using rustc directly. It does not assert the original package structure.

## Evidence

Change types: non-ui

Test results: From repository root run `mkdir -p work` and
`python3 research/work-items/RE-012-date-time-display-115/packed-stamp/replay.py`
using Python 3, GNU binutils and rustc 1.95.0. Exact options and bindings
are in replay.py. Two builds per library produced identical objects.
Only the new test executable runs. All node analysis is static.

Proof of change: At ELF VA 0x156d7fa the adapter calls the date formatter
through 0x64e1158. A nonzero AL skips both the space and the clock.
The space callback at 0x156d810 uses writer slot +32. Success advances
the input pointer four bytes before the tail jump through 0x64e1160.
The complete FDE [0x156d7f0,0x156d838) has 64/72 raw-equal bytes and
matches after its two GOTPCREL fields. The callback's concrete vtable
is caller-specific and remains open.

The full date FDE [0x1628bc0,0x1628dcf) has 501/527 raw-equal bytes.
Six four-byte relocation fields leave two genuine differing bytes at
+0x27 and +0x2c. The unsigned branches above 732 and at least 733
select the same failure indices. Both remain unmasked. The target calls
0x1680cbf with location 0x6405468. Location records differ as logged.
No claim about unwinding or panic text. The signed year template at
0x459860 matches eight bytes and the independently generated Gregorian
delta table matches all 733 bytes at 0x46bfcb. The encoded common bit
selects the calendar independently of the signed year. Indices 0 and 1
produce month/day 00-00. These findings concern formatter behavior only.

Runtime logs: [Raw comparison and Rust checks](offline.log) include all
disp32 fields, destination checks, single-bit controls at 565 matching
non-relocated positions, 733 table-based outputs and 291 pre-write panics.
Seven cases exercise every prefix limit plus downstream hour rejection.
The synthetic sink splits strings into characters. No concrete allocator
or native callback implementation is assumed.

Of two compared bodies, zero raw matches, one normalized only, one
unmatched. Existing node115-foundation-daily-liner-156d7f0 and
node115-thinlto-1628bc0 already cover these addresses. No registration
or gate requested. Next trace the raw timestamp producer at a specific
caller and determine which invalid combinations it excludes.
