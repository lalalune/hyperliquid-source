# RE-001 #3914 · Reference oracle changes inside the L1 vote tracker

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base dd905af0622. Static only. No registry or acceptance gate change.

## Which value is shared by the two L1 paths?

The [inventory](../RE-001-node115-l1-shared-binary-inventory/undecided.tsv)
left 0x46b4230..0x46b45b3 at R7. [paths.log](paths.log) records each
instruction boundary and destination. UniqueKeyState at 0x3682290 calls
QuorumStatus at 0x3677840 on the first 240 bytes, then writes vts from
+240. Q reaches 0x46b9320 directly. A vote key reaches it through
0x465fa90 and 0x46216e0. Tag 109 less 20 selects entry 89 at 0x7d701c.
The TT arm passes d, o and s at +8, +56 and +88. The d field and both
collectors call the same 899-byte writer. Its five keys appear in order.

The [reader selectors](../RE-001-i3914-tracker-modes-115/) use the array
at 0x6491fa8. Its TT slot 89 selects 0x4688118 in the MessagePack reader.
Two calls inside the named variant reader 0x319d240 reach 0x31669d0.
Relocated strings name VoteGlobalAction::SetReferenceOracleConfig and
UnvalidatedReferenceOracleConfigChange, including field counts 3 and 5.
This supports R1 for the latter type, probable action-wire by its
[sole holder](../RE-001-node115-function-owners/slice1-type-settlements.tsv).
The type of the scalar key in isolation remains a separate ownership question.

| Native change offset | Key | Tested representation |
| --- | --- | --- |
| 42 | m | 0, 1, 2 write e, a, d and 3 writes null |
| 0 and 8 | n | present word and unsigned 64-bit count |
| 16 | r | owned string with the high bit alone for absence |
| 40 and 41 | k and c | 0 false, 1 true, 2 absent |

The o ring uses 72-byte pairs with a string key. The s ring uses 56-byte
pairs. At 0x4207951 the writer compares **one byte** to 1 before choosing
nativePx or usdtUsdcPx. The [prior map probe](../RE-001-node115-pretty-oracle-fields/)
correctly models the stride. A numeric Index as in the historical Rust
action probe gives different output for either populated key. Skipping n,
r, k, c or empty s as in the trading-state probe also changes the stream.
Both earlier sources are left intact.

## Checks and limits

[oracle.rs](oracle.rs) builds typed action-wire inputs, round trips each
through GlobalVote in map and array modes and checks the complete payload
suffix against an independent Serde model. Only the outer action envelope
differs. It encodes the entire tracker separately as pretty JSON, compact
and named MessagePack. The gzip file holds the 864 hex lines from Rust.
[replay.py](replay.py) constructs the native records independently and
compares bytes from the static x86 interpreter. Only memcpy is modeled.
All other visited calls use target instructions. The ELF is never run.

Each of 144 combinations of mode, count presence, string presence and
two three-state flags goes through Q with empty vts and through N with
one vote. Counts include 0 and u64::MAX. Strings include empty, Unicode,
quote, backslash and control bytes. Rings have zero to two entries with
both head positions tested when populated. No tree, populated voter set,
allocation failure, value validation or consensus transition is claimed.

| Entry | Format | Writes | Equal bytes |
| --- | --- | ---: | ---: |
| 0x3682290 | Pretty JSON | 576 | 412740 |
| 0x28a01e0 | MessagePack Vec | 1152 | 95824 |
| 0x28a4d20 | MessagePack buffered | 1152 | 95824 |

The [log](replay.log) includes three one-byte controls on each JSON route.
Changing the m reference, its inline null or the scalar comparison changes
exactly the expected text. An initial null control incorrectly expected
unrelated absent fields to change too. It now checks only the m literal.
An exploratory Rust 1.95.0 single-unit ThinLTO build of the prior map
probe produced 891 bytes for the change writer. Outlining more field
calls gave 894, still differing in error tests and argument passing.
There is no byte-match claim for the 899-byte function.

## Reproduction from the repository root

```sh
p=research/work-items/RE-001-i3914-tracker-oracle-115
python3 -B "$p/paths.py"
d=$(mktemp -d work/oracle.XXXXXXXX)
bash "$p/build.sh" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_tracker_oracle_115.py
```

The build reuses the locked offline Twap writer harness for Serde dependencies
and builds action-wire separately. It checks regenerated Rust bytes before replay.
