# RE-001 #3906 Foundation ISO weeks and redundant date constraints

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
working revision af12ba9919c120110ecd42451c03d0837f191476.

## Evidence

Change types: non-ui

Proof of change: Previously a week year, ISO week and weekday without
calendar year or ordinal yielded missing. Independent MIT
src/node115-date-time-display/src/iso_stamp.rs uses the Monday of Jan 4's
week to construct the date and the Thursday of a calendar date's week
to validate the reverse direction. Both passes use parsed_stamp::convert.
The split-year pivot only supplies a candidate construction year. Redundant
constraints compare the original parts against the resulting date.

Runtime logs: [offline.log](offline.log) records raw bytes by ELF VA
(text file offset VA minus 4096), FDEs, relocation rows and tool versions.
In 0x1627430..0x1627af5 the second split group starts at +40.
After calendar and ordinal precedence, 0x16278e2 requires ISO year,
week (+88) and weekday (+160, absent 7). 0x1627922 via RELATIVE slot
0x64e1b50 reaches 0x1628dd0..0x1628f50. The constructor indexes
0x46be3b by year modulo 400 and tests mask 0x406 at the flag bit to
extend the limit from 52 to 53. It subtracts the low three flag bits
(plus seven if below three) from seven times week plus weekday. Ordinal
underflow and overflow adjust year before checking representability.
Zero return reaches range. Calls at 0x1627934 and 0x16279f2 check
calendar and ordinal consistency. In the opposite direction 0x162777d
and 0x1627c94 both reach 0x162ab10..0x162ac38 via 0x64e0bc0. The
result supplies signed year above bit 9 and week in bits 4..9.

[negative.log](negative.log) preserves the first failed local comparison.
December 32 paired with ISO -200 W01 Tuesday initially gave range.
At 0x1627bd1 a redundant day mismatch returns false and 0x1627948
takes conflict. The final Rust maps failed redundant calendar validation
to conflict only after a successful ISO construction.

## Reproduce

Use the locked Chrono 0.4.38 oracle as in ../split-stamp (shared lock
drift). Only local Rust executes. Run from repository root.

```bash
b=work/iso-replay
git worktree add --detach "$b" 032dcdc728070efc9ea050cee973f3eaa17ff1e7
mkdir -p "$b/work"
p=research/work-items/RE-012-date-time-display-115
s=src/node115-date-time-display/src
cp -r "$p"/{ordinal-stamp,civil-stamp,split-stamp,iso-stamp} "$b/$p/"
cp "$s"/{ordinal_stamp,civil_stamp,split_stamp,iso_stamp}.rs "$b/$s/"
(cd "$b" && python3 "$p/iso-stamp/replay.py") | diff - "$p/iso-stamp/offline.log"
```

Test results: 2120953/2120953 timestamp results matched including
year limits, missing fields, contradictory months, split years, week
0/53/54/u32::MAX and epoch retry. 156800/156800 direct target formula
probes across a 400-year cycle agreed with Chrono on validity and, for
valid weeks, signed ordinal. Rustc 1.95.0 edition 2024 -O -C
overflow-checks=yes produced identical objects twice. Corrupted digests
rejected. make verify passed, make catalogue-check failed with
"Stale catalogue: README.md" on the working revision before this packet.
No shared files changed. No normalized comparison, registration or gate
requested. These are logical fields, excluding invalid weekday tags and
panic handler identity. Next recover Sunday/Monday week selection and
week zero via 0x1627320.
