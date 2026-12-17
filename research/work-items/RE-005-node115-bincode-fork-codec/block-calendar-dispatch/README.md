# RE-005 | Decode replay and gossip block dates through the standard slice API

Serialization fork, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 08325e50bafd79a15dedcca6173a68d6a24baa43.

## Evidence

Change types: non-ui
Proof of change: before.log shows the new block_calendar integration test
on base failing for missing Decode implementations. src/bincode-fork/src/
now supplies Decode for BlockHeaderWire, BlockWire, GossipResponseWire,
GossipResponse and ReplayWire in de.rs. The calendar callbacks remain
available. The private calendar.rs module in lib.rs uses arithmetic with
no new package or changes to dependent workspaces.
Runtime logs: check.log has tool versions, hashes, static evidence and
comparison output. From repository root run

    bash research/work-items/RE-005-node115-bincode-fork-codec/block-calendar-dispatch/check.sh

ELF VAs in the log show the header prefix call at 59d5f3c and the
complete timestamp and date FDEs. At 4ece96a the call through 64dfff0
resolves by RELATIVE to 1628f50. The year gate at 162904b..1629057,
flag access at 162905b, shifts by 13 and 4 and final masked admission
agree with RE-014-daycount-date-115. See sibling header-time-admission
for the seconds and nanos checks and replay-envelope for dispatch.

## Independent comparison

The Rust formula starts at CE day one and partitions each 400-year period
into centuries, four-year groups and years. Clamping the century and
single-year indices retains the extra final day of long periods. Gregorian
year lengths make invalid ordinals unreachable. An i64 intermediate avoids
i32 subtraction overflow. Days overflowing the native addition of 365 are
already outside the admitted year range. Weekday bits advance from the
year-one value 6 by elapsed days before the current year modulo seven.

Test results: 82 passed in each locked offline profile. Tests exercise
literal epoch and negative-second blocks in both envelopes, suffixes,
re-encoding, and an out-of-range nested proof leaving the parent unread.
dates.rs separately enumerates years using adjacent differences in the
401 target bytes at 46bcaa for lengths and 400 bytes at 46be3b for flags.
File offsets equal VAs in this section. All 191491529 admitted day words
agree. Six exterior probes return zero. The separately compiled daycount
crate checks every first and last day, years -400 through 399 in full
and the exterior probes. Incrementing the weekday offset fails immediately.

Only local Rust ran. No captured execution, native panic or ABI closure,
byte match, normalization mask, registration or gate claim. Invalid dates
outside the six probes are covered by arithmetic reasoning only. Next
compare the generic ClientBlocks decoder's charges and error positions
against decode_payload_prefix_metered across nested vote failures.
