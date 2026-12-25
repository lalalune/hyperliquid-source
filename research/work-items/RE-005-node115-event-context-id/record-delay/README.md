# RE-010 #3914 · Delayed second clock for grouped ledger records

Linux x86-64 l1-shared, node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8ab0cc7692757ef26e363543688eb19495a03a0e.

## Reproduce

From root with Python 3.12.3, pyelftools 0.33, GNU binutils 2.42,
rustc 1.95.0 and cached dependencies of record-utc/clock.lock.
Only the synthetic boundary program runs. Static node inputs.

```sh
set -e
d=research/work-items/RE-005-node115-event-context-id/record-delay
for i in 4 5; do
  bash "$d/replay.sh" "work/i3914/delay$i" > "/tmp/delay$i.log"
  cmp "$d/offline.log" "/tmp/delay$i.log"
done
```

## Evidence

The record-send callback left the adjustment unresolved. The [comparison](offline.log)
follows the three indirect calls on the nonzero delay path of 0x51ca4e0
and the nested round binding in the conversion fallback. All addresses
are ELF VAs. The full enclosing FDE and branch bytes are in record-send.
At 0x51ca5be the binary loads f64 0.1. Its checked addition uses the
12-byte maximum at 0x4679d0 on failure, reached from 0x51ca6e2.
The separate Rust wrapper uses R14 for the fallback address where the
recorder uses R15. Only the resolved data is compared there.

The scratch build uses the existing src/node115-base cadence and time
implementations with Chrono 0.4.41, overflow checks and ThinLTO. Forcing
duration_from_seconds out of line preserved the edge that disappeared
in the first constant-argument build. No original compiler settings inferred.

| Call VA | RELATIVE destination | Helper | Raw equal / FDE | Equal outside fields |
|---|---|---|---:|---:|
| 51ca5c6 | 15ed960 | duration_from_seconds | 521/545 | 521/521 |
| 51ca623 | 162a9a0 | overflowing_add_signed | 306/354 | 306/306 |
| 51ca693 | 16290d0 | add_days | 508/556 | 508/508 |
| 15ed977 | 63efe40 | round | 105/113 | 105/105 |

30 four-byte PC32/GOTPCREL fields from saved objects plus two decoded
RIP displacements in round (+8,+20). Complete function symbols against
FDE extents. 885 resolved data bytes include 20 at the recorder, four
distinct doubles, two 16-byte vectors and 401+400 calendar bytes.
The calendar data overlaps record-utc. The normal 0.1 path does not
need the fallback round call.

## Results and limitations

Two matching build logs. Changing any of the three linked helper slots
or the last byte of each data comparison breaks agreement. Four leap-day
carry cases and maximum saturation passed in independent Rust execution.
Existing foundation bodies only. No registration or gate requested.
The wrapper is a call and data witness. Whole recorder integration,
panic locations, cleanup and final ELF layout remain open. Next follow
the growth edge at 0x51ca538 with the 248-byte ledger element.
