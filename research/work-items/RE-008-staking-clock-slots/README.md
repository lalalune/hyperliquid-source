# RE-008 #3928 · The two signer clocks and staged rewards in CStaking

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference def335f8e2 and the [profile builds](../RE-008-staking-profile-rows/).
ELF VAs, exclusive ends. Object addresses below are offsets in the visitor.
Can the four extra calls in the derived visitor run when a clock field
passes its duplicate check? Can we distinguish its two clock slots from
the identically sized reward map all the way through output and cleanup?

## Evidence

The caller at 0x1e91e20 agrees outside its fields. Its E8 at 0x1e91f0b
and the corresponding local section reference select the map visitor
[0x1d793e0,0x1d7f619) and the compiled visit_map. Replay the
[dispatch and output decoder](../RE-008-staking-cstaking-json-map/)
on both bodies, including the 27-entry table, 26 names, duplicate
diagnostics and 59 output stores. Trace three entries in detail.

| Index and inferred field | Target call | Object call | Target stack | Object stack | Result |
|---|---|---|---|---|---|
| 10 jail_until | 0x1d7ab7f | +0x17c3 | 0x300 | 0x1d8 | 0x1a8 |
| 11 signer_to_last_manual_unjail_time | 0x1d7a1b6 | +0xdd6 | 0x2c0 | 0x1f8 | 0x1c8 |
| 15 validator_to_staged_rewards | 0x1d7a54e | +0x1192 | 0x320 | 0x320 | 0x208 |

All three start with the same first word as RBP, 0x8000000000000001.
The first two call 0x2d87af0, the third calls 0x2d6d570. For each arm
the JNE to the duplicate diagnostic excludes a different old word.
The whitespace loop tests bits 9, 10, 13 and 32, updates the cursor
through R12 and reaches the colon comparison. The reader receives
RSP+0x108 and R12. A first result word equal to RBP takes the error
branch. The target otherwise copies two words and one 16-byte tail
to the slot and jumps to 0x1d79531. The three output pairs each reload
both halves of that slot and write them in order, even when the upper
half is stored first. The compiled offset_of! values agree.

## What the extra calls do

In the probe the clock arms spill the new tail to RSP+0x190. They reload
the old first word into RSI and negate a copy. JO would take the tree
path only for 0x8000000000000000. The next CMP and JE skip the release
path for the actual old word, RBP. Thus on the traced success paths
neither call runs. This inference assumes the ordinary Rust calling
convention, preserved RBP, a disjoint reader, and writes confined to
the result and reader state. No stack word in the clock slots overlaps
the 32-byte return or the spill. The verifier checks the loop, the
reader setup, both branches, the release arguments, and the rejoin at
the stores. It tests zero, one, the tree tag, the empty tag and its
successor as branch controls. The last is a synthetic word only.

| Probe arm | Release through GOTPCREL | Tree drop through PLT32 | Store |
|---|---|---|---|
| 10 | +0x1828 | +0x1a9f | +0x1aa4 |
| 11 | +0xe3b | +0x19f7 | +0x19fc |

These account numerically for 17 vs 15 sdallocx calls and four vs two
clock tree calls. The staged reward arm stores directly in both builds.
The target copies slots 0x300 and 0x2c0 to 0x5c0 and 0x620 at 0x1d7c45b
and 0x1d7c511. The probe uses 0x5c0 and 0x5e0. At the second field's
first cleanup the target sets RDI from 0x2c0 at 0x1d7e7f4, the probe
from 0x5e0 before +0x553b. The records preserve all nine local argument
setups on each side. Reachability of every exceptional edge is open.

## Implementation and comparison

The two 39-byte drop_in_place bodies are identical before placement.
Their +0x10 tail fields resolve to different 845-byte tree drops. The
six references to 0x1d93c20 reach 0x2474870, with ESI immediates 0x170
and 0x1d0. The three references to 0x1d98570 reach 0x2474d20, with 0x140
and 0x1a0. These support the respective CSigner/Time and CValidator/Wei
pairings in the independent Rust model. Swapping the child targets fails
even with the masks. Both reference navigate.rs 600:48 through 0x642fba8.

Two builds reproduce [records.json](records.json). Four existing FDEs,
0 raw-equal and 4 equal outside fields, 1706/1768 bytes equal raw,
1704/1704 equal outside 16 four-byte PC32, PLT32 and GOTPCREL fields,
1768/1768 after target-derived placement with addend -4. Check complete
CIE/FDE placement, GOT pointers and location bytes. Changing a bit at
each placed field passes the mask and fails exact comparison. Shifting
each target slot by 8 or output by 16 fails the path checks. No new
window, duplicate credit or gate change.

The earlier visitor measured 25717 bytes. Here it measures 25512 vs
25145 and has 225 vs 221 calls. The two probe readers measure 1744
and 1747 vs 1735 each. No aligned score or common mask for these
mismatches. The four helpers do not establish the whole visitor,
reader behavior, LSDA equivalence of the visitor, original types,
allocator internals or whole-ELF linkage. Next isolate the different
source slot for the first cleanup of field 11.

## Reproduce

Repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Use two fresh names or reuse
the two profile builds. These are locked MIT probes using eleven
library codegen units and ThinLTO import limit 95. Static only.

~~~bash
b=research/work-items/RE-008-staking
p=$b-clock-slots
for v in a b; do
  bash "$b-wei-reader/build.sh" "w82$v"
  bash "$b-cstaking-reader-paths/build.sh" "r82$v" "work/json5/w82$v"
  bash "$b-profile-rows/build.sh" "p82$v" "work/json5/r82$v"
done
python3 -B "$p/verify.py" work/json5/p82{a,b} >work/clock-slots.log
cmp "$p/offline.log" work/clock-slots.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
