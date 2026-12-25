# RE-009 · #11359 · Fixed fields of delayed actions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The slot 41 action visitor 0x3714e60 hands 15 additional indices to
fixed-width list visitors. For each one the first element of the
payload follows the action word. The native lists specify the column
order. For example, index 47 passes two 20-byte fields from offsets
48 and 68, two words from offsets 32 and 40, then the first 32 bytes.
Indices 11, 73 and 76 share visitor 0x43d40d0 but keep distinct tags.
Indices 32 and 44 have different visitors with matching column offsets.

Run `python3 -B research/work-items/RE-009-node115-delayed-fixed-fields/replay.py`.
The script reuses the shared-action dispatch trace and captures each
list handoff with a temporary observer. It records the size, visitor
and runner, then each field's offset, width, descriptor, visit and
create addresses. With the observers removed, the #115 interpreter
replays 30 single values, 15 repeated groups and seven mixed groups.
Every resulting leaf agrees with the original slices in visitation
order. The unconsumed padding varies between inputs.

The Rust tests compare all 52 encoded trees and digests. The examples
exercise byte projection and use arbitrary byte patterns. They do not
establish application-level validity of these fields. The unavailable
cases remain separate. This supplies 15 of the 92 slot 41 action
indices for a cumulative 29, without claiming full checkpoint parity.
See `offline.log` for the original missing capture and Linux checks.
