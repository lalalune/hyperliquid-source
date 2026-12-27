# A transport holder of AlertConfig, and a bounded NodeIp check

Linux node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source snapshot b159dbbb2f. Static reads only. No change to an owner,
list, byte count or gate.

## What can be concluded

There is direct evidence for **a transport holder of AlertConfig**. This
supports transport as a T3 lead independently of its reviewed table row.
It does not establish that all holders belong to transport. For NodeIp
the reviewed T4 row remains a convention. Neither type is settled here.

The two reset bodies at 0x59db700 and 0x59db990 carry a Location at
0x64b6f68, net_utils/src/rate_limiter.rs:131:20. Both pass the address at
receiver +0x28 and this Location to 0x57d32a0, at +0x224 in each reset.
The refresh calls 0x50dd140 at +0xbe. The JSON path continues through
0x5257fc0 to 0x526d450. Two comparisons there cover the overlapping
16-byte spans of the 27-byte key bucket_limit_mult_threshold. The same
decoder passes a descriptor pointing at the exact 33-byte text
`struct AlertConfig with 1 element`. The disputed 0x47613c0 refers to
another copy of that description.

At 0x57d3363 the low-bit clear branch reaches 0x57d3420, which stores
the returned word into tracker +0x18. The sum of the two offsets is
0x40. The charge routine 0x59db3a0 checks the optional source at +0x28
and multiplies by the word at +0x40 at 0x59db5fb. The check binds these
specific instructions and direct transfers, not every control path. See
[rate bucket evidence](../RE-012-node115-rate-buckets/README.md) and
[configuration file evidence](../RE-012-node115-ip-config-file/README.md)
for the interpretation.

Under the [owner rules](../RE-001-node115-ownership-rules/rules.md)
including 7eac2c9c, the Location is the caller of a generic tracker
refresh. It identifies the limiter. It is not an own-file witness for
a method on AlertConfig. T3 looks through generic wrappers but needs a
complete set of holders. R4 also cannot infer a method's receiver from a
single caller or a nearby source line.

## Writer-bracket screen

The screen uses only the 452 own-location rows in the published function
owner table, excluding claims derived from a registration. It takes 21
counted rows whose inventory evidence mentions NodeIp and all 46 further
rows mentioning it in the scope audit (31 published and 15 proposed).
This deliberately includes readers, which cannot prove T2. None of those
67 starts has a same-component bracket within 20,000 bytes using this
anchor set. Of the alert save and serializer at 0x4773b90 and 0x4783f20,
only the latter is bracketed, by transport anchors at 0x4781880 and
0x4784e90. One such instance cannot meet T2's two-unit condition.

The anchor set is incomplete. A body already classified by another rule
can still contain a usable Location. Further work needs a census of the
writers and first-party anchors, with the traveling-line exclusions,
and holder decisions independent of registrations. The consensus
node_ips.rs filter and CStaking's disabled_node_ips use are insufficient:
a consumer of a network address is not necessarily a method of NodeIp.
This screen cannot exclude a T1 base instance or additional holders.
The type rows in type-owners.tsv name transport but give no source path.
A negative result here does not move rows out of scope. An unmatched
function with a transport lead still keeps the gate open.

## Replay

Run `python3 -B research/work-items/RE-001-i11362-alert-holder/check.py`
from the repository root and compare with offline.log. The controls in
`tests/test_alert_holder_115.py` change seven individual operand bytes.
