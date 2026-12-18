# RE-012 #3927 | Required gossip priority and optional replay files

Component node-runtime, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 77930118e64a4afb0f073bf3378fc3388cfa33a9. MIT probe.
The [reload](../RE-012-node115-delay-schedule-4fbb630/README.md) and
[replay](../RE-012-node115-replay-load-5a6d760/README.md) comparisons
previously left their document readers opaque. Two reader bodies are now
relocation-qualified. Four helper comparisons are included without new credit.

## Reproduce

From the repository root on Linux x86-64, using fresh directories, rustc
1.95.0, binutils, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Only the reconstructed Rust is compiled. No captured program is run.

```sh
d=research/work-items/RE-012-node115-gossip-reader-50db930
for x in a b; do
  bash "$d/build.sh" work/read7$x
  bash "$d/build.sh" work/quorum7$x replay
  python3 -B "$d/census.py" --build work/read7$x --replay work/quorum7$x
done
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node_runtime_delay_schedule_snapshot_115 tests.test_node_runtime_replay_cold_quorum_load_115 tests.test_transport_ip_config_reader_115
bash "$d/build.sh" work/no7 no-depth
python3 -B "$d/census.py" --build work/no7 --replay work/quorum7a  # expected LSDA rejection
objdump -d -Mintel --start-address=0x5260b00 --stop-address=0x52615bd artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5265fc0 --stop-address=0x5266fc0 artifacts/node/115/hl-node
```

[build.sh](build.sh) stages the existing MIT [reader](../RE-012-node115-ip-config-reader/model/src/lib.rs)
workspace and Cargo.lock, replaces its reload type, and enables serde_json
unbounded_depth. Release ThinLTO, overflow checks, five model CGUs,
jemalloc, saved objects and linker relocations. For replay only, inline
the generic reader into [optional.rs](optional.rs). The comparison uses
the post-LTO objects. Use --write with both builds to refresh the stored
slices and report. Only the replay reader is registered here via tools/register_census_delta.py
and tools/shard_byte_windows.py in the node-runtime shard. The independent
gossip comparison adds no window. The [existing registration](../RE-009-node115-abci-config-readers/README.md)
covers the same interval at 0x50db930.

## Evidence

Addresses are ELF VAs. At 0x57d2d51 the file tracker calls 0x50db930.
The expanded path comes from slot 0x64e0948. Its regular-file test
at 0x50db95f through 0x64e0950 can reach the missing-file format at
0x446b15. This failure stores 2^63+1 in the first word. On success,
0x50dbb7e or 0x50dbc45 transfers 40 bytes. The gossip JSON entry
0x5257cb0 calls 0x5260b00. At 0x52613ad its visitor table 0x64a44c8
has slot +24 relocated to 0x5a2f3f0, which passes the 31-byte
`struct NodeGossipPriorityConfig` at 0x93a427. Duplicate-field branches
load `enabled` and `ip_to_override_index` at 0x92044f and 0x920456.
The array arm reaches 0x525f900 before 0x4dab910. The object arm calls
the same two functions. This connects the delay snapshot with the
[gossip keys](../RE-001-node115-gossip-priority-keys/README.md) independently
of the startup MessagePack path.

At 0x5a6d801 the replay caller enters 0x50db0f0. The original path
is tested first at 0x50db11a. A negative result takes 0x50db16a and
returns the high bit alone, interpreted as Ok(None). No expansion occurs
on this path. A positive result triggers expansion and a second test at
0x50db142. Failure here is an error (high bit plus one at 0x50db33e).
Only the tag is meaningful for None. The success result spans 80 bytes.
The JSON arm calls 0x5258920, then 0x5265fc0. At 0x5266c71 the visitor
table 0x64a4588 has slot +24 relocated to 0x57d1970. Its 23-byte
expectation at 0x935eee is `struct ColdQuorumL1Hash`. The three
duplicate-field paths at 0x5266c9d, 0x5266ceb and 0x5266d39 load
`l1_hash`, `a` and `b` with lengths 7, 1 and 1. Cleanup at 0x525c200
uses capacities at +0 and +24, both multiplied by 72.

Both readers test the final extension against the three bytes at
0x91c30a through 0x159fca0. The model uses ASCII-insensitive rmp.
That arm sets depth 32 and calls 0x49eea80 or 0x4a49820. Other paths
use read_to_string and JSON. Both JSON wrappers initialize a word
0x8000 and test trailing bytes against 0x100002600 (tab, LF, CR,
space). On trailing input they call 0x5259050 and dispose of the decoded
value. Both readers call 0x50dd470, 0x50dd4f0, 0x50dd570 and 0x50dd610
for binary read, text read, binary decode and JSON errors respectively.

## Implementation and comparison

[census.json](census.json) retains object bytes, SHA-256s, raw differences,
symbols, ordered bindings, FDEs and LSDA bytes. [offline.log](offline.log)
records two clean builds per profile and the no-depth control. Each row
has one complete STT_FUNC and one overlapping FDE with the same bounds.

| Half-open range | FDE | Raw equal | Equal outside fields | Fields | LSDA |
| --- | --- | ---: | ---: | ---: | --- |
| 0x50db930..0x50dbcb0 | 0x131ac08 | 810/896 | 800/800 | 24 | 0x38c72c |
| 0x50db0f0..0x50db52c | 0x131ab70 | 986/1084 | 976/976 | 27 | 0x38c6ec |
| 0x5257cb0..0x5257e24 | 0x1337ae0 | 343/372 | 336/336 | 9 | 0x39c04c |
| 0x5258920..0x5258a92 | 0x1337c98 | 344/370 | 338/338 | 8 | 0x39c14c |
| 0x525c270..0x525c297 | 0xf647a4 | 31/39 | 31/31 | 2 | none |
| 0x525c200..0x525c240 | 0xf64768 | 56/64 | 56/56 | 2 | none |

Only four-byte PC32, PLT32 and GOTPCREL fields with addend -4 are
excluded. Each must resolve to its expected target or slot. The script
checks dynamic referents, both reader-to-wrapper and wrapper-to-drop
symbol pairs and the three linked literals. Internal branches remain
compared. CFI matches outside CIE backlinks, initial PCs and LSDA pointers.
LSDA comparisons cover 32, 32, 40 and 20 bytes. The personality slot
is 0x64efa28. All 2,825 low-bit flips and 12 length controls fail.
Disabling unbounded_depth still gives a 372-byte wrapper but changes
the initialization to byte 0x80 and fails the LSDA comparison. An earlier
Ok(None) early return in the replay probe gave 1,087 bytes. Wrapping
the conditional in Ok merges the None and success copies.

## Limits

The two specializations have distinct callers, layouts and error handling.
The JSON wrappers belong to serde_json. Neither the wrappers nor their
drop glue add first-party rows. The reader's path expansion, regular-file
probe and LimitedDisplay use link-time substitutes. [cold.rs](cold.rs)
models storage only. Its two vectors and trailing four words do not
establish wire types. [config.rs](config.rs) models a ring/tree niche,
with speculative key and rank types, map decoding and defaults. Visitor
names come from target data. Neither derived decoder is claimed equal.
No runtime, full denominator or whole-ELF claim. Identity remains open.
Next compare the 0x5260b00 struct decoder and its 0x4dab910 map path.
