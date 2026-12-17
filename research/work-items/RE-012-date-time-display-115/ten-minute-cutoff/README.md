# RE-001 #3906 Foundation ABCI state timestamp cutoff

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base da42463545680964b97f0e8fb2aac000f5b51e71. Independent
MIT Rust in src/node115-date-time-display/src/state_cutoff.rs.

Change types: non-ui

Test results: Run
`python3 research/work-items/RE-012-date-time-display-115/ten-minute-cutoff/replay.py`
from repository root with work/ present. Linux x86-64, Python 3,
Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0. Direct edition 2024
rlibs with -O -C overflow-checks=yes. Two identical cutoff objects.
Only local checks run. The clock sample is explicit.

Proof of change: Previously the clock shift and stamp writer were isolated.
The initial dispatch table entries at ELF VAs 0x604188 and 0x60bae0
select +0x38 in FDEs [0x2ae6d70,0x2ae7fc4) and [0x2cb2570,0x2cb37c4).
Their 493-byte prefixes through +0x1ed agree after resolving and excluding
13 RIP disp32 fields per prefix. Table and panic location addresses differ.
The pointer loaded through +0x8a8 is dereferenced and the 12 bytes at
+0x60 copied into both a working stamp and the argument at rsp+0x180.
No date validation is visible before those copies.

At +0x94 the [clock shift](../clock-shift/README.md) receives the two
clock words, 600 and zero. For any returning shift here the displacement
is nonnegative, bounded by u32 seconds plus 600 and at most one correction.
Both guards pass and the reciprocal yields the exact quotient for all
49711 possible whole-day offsets in that bound. At +0x11f the date call
uses 0x64e0aa0. The complete date helper [0x16290d0,0x16292fc) preserves
low flags for an in-range ordinal. Otherwise it rebases via 400-year
cycles. The Rust uses the existing daycount constructor for this second
case. Only this caller's displacement range is implemented. Underflow at
cycle start with ordinal zero remains checked. A zero return selects all
three fallback words at 0x4679d0.

At +0x17a the clock sample comes through 0x64e0990. Signed date then
unsigned seconds and fraction compare the cutoff against that sample.
Equality continues. Strict expiry supplies the f64 at 0x459568 and the
original stamp via 0x64e0998 to the template at 0x43e047. The Rust
diagnostic renders these values to a fallible sink. Enclosing panic,
clock acquisition, outer dispatch and upstream stamp validity remain open.

Runtime logs: [offline.log](offline.log) includes raw instructions, table
bytes, bindings, source hashes and 669983 transitions using target
year offsets and flags for expectations. All supported year ends and
one full cycle cover midnight, exact equality and adjacent fractions.
Controls include malformed flags, cycle underflow, a corrupted expected
table, four prefix mutations and a template-derived text comparison.
No captured execution or compiled caller identity claimed. No registration
or gate requested. Next trace the producer of the +0x60 field before
dispatch to determine whether malformed flags can arrive.
