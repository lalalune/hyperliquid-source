# RE-005 #3912 · Optional text in the iii and ggg vote maps

Action-wire, Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 75912fff21 plus the companion xx packet. Can the two remaining maps in the
[xx collector experiment](../RE-005-i3912-vote-map-xx/) be reproduced
together? Two disjoint dependency FDEs, one distinct unlinked body.
No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0,
Python 3.12.3 and pyelftools 0.33. Use fresh output paths from the
repository root. Compilation and static ELF inspection only.

```sh
p=research/work-items/RE-005-i3912-vote-text-maps
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
for k in a b; do bash "$p/build.sh" "work/strings87$k" >"work/strings87$k.log" 2>&1; done
python3 -B "$p/census.py" work/strings87{a,b} >work/text-replay87.log
diff -u "$p/offline.log" work/text-replay87.log
python3 -B -m unittest tests.test_vendored_p20_rmp_115 tests.test_action_wire_i3912_serializers_rmp0814_115
```

Recording used --record, then --register via upsert_windows in the action-wire
shard and make catalogue. [build.sh](build.sh) uses the xx probe, its
locked RE-010 harness, rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229, release
O3, overflow checks, ThinLTO with import limit 250 and 13/12 units for
dependencies/binary. The probe retains collector addresses in both cases.

## Evidence

All addresses are ELF VAs. The 12,641-byte tagged VoteGlobalAction
parent 0x53b7790 and both complete intermediate functions on each path
agree outside relocations. The checker follows object symbols through
the calls below. It verifies all 114 table entries at 0x923044, the
VoteGlobalAction name and both tags. The owned parent has a 345-byte
tag writer instead of the 494-byte borrowed one.

| Index and tag | Parent call | Tagged call | Map entry call | Collector, end exclusive |
|---|---|---|---|---|
| 102 iii | 0x53b7da0 | 0x51238aa | 0x5308654 | 0x529dbc0..0x529e1e5 |
| 100 ggg | 0x53ba222 | 0x512bb5a | 0x530c4f4 | 0x52a65d0..0x52a6bf5 |

Offsets from each collector start are identical. The ring's value
address is key +24 at +0x1e0. The B-tree path calls 0x5137a30.
At +0x255 and +0x2f1 the two direct paths emit 0x92. The key goes to
0x57cf860. At +0x319 the first word of the value is compared with
0x8000000000000000. Equality emits nil (0xc0 at +0x34a), otherwise the
pointer and length at +8/+16 reach the same string writer. The buffered
tuple path uses 0x53169a0. This establishes optional text on the wire.
The [untagged state writers](../RE-008-node115-vote-variant-writers/)
reach the same collectors, without additional credit.

## Implementation and limits

The xx probe used PerpCoin and Text keys with Option<Text> for both values.
It gave 1570 and 1657 bytes. Using Text keys in both and Option<String>
in iii versus Option<Text> in ggg reproduces both collectors and retains
the xx match. The scratch change also covers ppp to keep the original
shared iii/ppp specialization. These newtypes are layout and inlining
choices. The bytes do not distinguish the original wrapper names.

Two clean builds reproduce [census.json](census.json) and
[bodies.bin](bodies.bin). Distinct symbols give identical complete
1573-byte bodies. Each target agrees at 1505 raw bytes and 1493/1493
outside 20 four-byte PC32, PLT32 or GOTPCREL fields with addend −4.
All 20 target destinations agree between the copies, including the
overflow location, relative GOT bindings and unwind PLT. Store the
unlinked bytes once at offset zero. Across 3146 target bytes, 3010
raw bytes agree. Neither FDE is wholly raw-equal.

[offline.log](offline.log) records both sets of 16 relative CFI rows
and identical 36-byte LSDAs at 0x39ee40 and 0x39f32c with five sites
each. Truncation, extension and all 3146 single-byte flips are rejected.
Nine direct sites per copy qualify in this build. The array header,
B-tree next and two write_str sites differ in size and use separate
linked comparisons. Allocator internals, exact build settings, transitive
calls and final placement remain open. No vtable operand observed.
Next isolate the 1271 versus 1201 byte write_str difference in this build.
