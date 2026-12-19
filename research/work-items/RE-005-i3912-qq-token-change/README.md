# RE-005 #3912 · VoteGlobalAction QQ in MessagePack

Action-wire, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree a9c635cb0c. Can the two nine-field QQ writers and their
specialized optional flag writers be reproduced in one build?

## Reproduce

From the repository root on Linux x86-64. Use rustc and Cargo 1.95.0,
Python 3.12.3, pyelftools 0.33 and GNU binutils 2.42. Static ELF
comparison only. Neither the captured node nor the rebuilt program runs.

```sh
p=research/work-items/RE-005-i3912-qq-token-change
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/tfresh81a
bash "$p/build.sh" work/tfresh81b
python3 -B "$p/census.py" work/tfresh81a work/tfresh81b >work/treplay81.log
diff -u "$p/offline.log" work/treplay81.log
python3 -B -m unittest tests.test_action_wire_i3912_serializers_rmp0814_115
```

Each clean output directory goes directly under work/. The build uses
the [locked harness](../RE-010-i3912-action-serializers-rmp0814/harness/)
and a scratch copy of src/node115-alt-trading-action-serialize.
The existing MIT TokenChange and its Serialize derive are unchanged.
The harness uses rmp 0.8.14, rmp-serde 1.3.0, serde 1.0.229 and
tikv-jemallocator 0.6.0 with ThinLTO, opt-level 3, overflow checks,
13 dependency units and 20 or 16 binary units. The four roots in
vote.rs exercise to_vec_named and an owned Vec with struct_map.
Use `--record` to regenerate the two comparison files, `--register`
separately for the action-wire shard, then `make catalogue` and
`make verify catalogue-check`.

## Evidence

All addresses are original ELF VAs. The following two sites load
VoteGlobalAction at 0x454da0, QQ at 0x924a4f, and variant index 87.
Entry 87 of each signed displacement table (0x922cb4 and 0x922e7c)
reaches an add of eight to r14 at 0x53b4c8f and 0x53b717f.
The replay verifies both entries and both direct calls in each chain.
The [RE-008 parent comparison](../RE-008-i3926-global-vote-53b2db0/)
covers the switches. Uppercase QQ is distinct from lowercase qq.

| Vote FDE | Call | Newtype wrapper | Call | Payload |
|---|---|---|---|---|
| 0x53b2db0 | 0x53b4cb9 | 0x5301830 | 0x5301888 | 0x53a91d0 |
| 0x53b52a0 | 0x53b71a9 | 0x5304660 | 0x53046aa | 0x53a96c0 |

In the first payload a nonzero byte at serializer +11 selects a
nine-entry map through 0x57ce100, otherwise a nine-element array
through 0x57ceba0. In the second, byte +27 selects the inline
0x89 or 0x99 prefix. The first three named keys in the second are
inline one-byte strings. Both layouts give the following wire order.

| Key | Payload offset | Observation or model |
|---|---:|---|
| d | 16 | optional text, pointer and length at 24 and 32 |
| D | 40 | optional text |
| r | 64 | optional text, modeled as DecimalString |
| w | 88 | optional text |
| e | 160 | optional bool, byte 2 selects none |
| b | 112 | optional text through a shared field writer |
| m | 0 | optional u64 passed in two registers |
| a | 161 | optional bool via the two specialized helpers |
| A | 136 | same writer as b |

The first three text paths compare against the high-bit sentinel
and write nil (0xc0) on absence. The first writer loads the address
of byte 161 at 0x53a94b9 and calls 0x54333a0 at 0x53a94c6. That helper
loads the literal a at 0x924679 and tail-jumps to 0x52f0560 on Some.
The second passes the flag byte to 0x54346e0 at 0x53a99e2. Its helper
emits 0xa1 and 0x61 inline for the named key. The semantic meaning
of each letter and the decimal interpretation of r remain inferences.

## Implementation and comparison

The initial two-root build at 20 units gave 1,245 and 1,231 bytes.
It folded the m key and passed a as a parameter. context.rs supplies
a second struct using optional u64 fields with different key lengths.
It also supplies a distinct boolean newtype for other vote structs.
This preserves the m key arguments and specializes a. These are
code generation probes only. Neither the extra struct nor the newtype
is asserted to exist in the target. The 16-unit controls in census.json
retain mismatches of 1,226 and 1,126 bytes against the two payloads.

| FDE, end exclusive | Bytes | Raw equal | Equal outside fields | Fields | CFI rows |
|---|---:|---:|---:|---:|---:|
| 0x53a91d0..0x53a96ba | 1,258 | 1,151 | 1,130 | 32 | 16 |
| 0x53a96c0..0x53a9b94 | 1,236 | 1,144 | 1,124 | 28 | 16 |
| 0x54333a0..0x54334db | 315 | 298 | 295 | 5 | 18 |
| 0x54346e0..0x5434813 | 307 | 292 | 287 | 5 | 12 |

Two clean builds agree. bodies.bin concatenates unchanged STT_FUNC
sections. census.json records the source offsets, digests and all
four-byte PC32 literal and PLT32 transfer fields with addend -4.
Every table row matches its full FDE outside those fields. No LSDA
or vtable reference appears. The checker rejects changes in length
and one bit at every byte including operands. offline.log records
the exact replay.

## Results and limitations

Four relocation-qualified functions, zero raw-equal. The 2,494
payload bytes are first-party. The other 622 bytes are rmp-serde
SerializeStruct specializations, tagged vendored-crates.

Thirteen distinct outgoing destinations qualify outside their own
fields in this build. Four differ in extent. The map and array length
helpers each give 713 vs 735, the two string writers give 1,270 vs
1,201 and 532 vs 650. The checker independently compares the full
target bodies to the [RE-002 linked code](../RE-002-node115-rmp-encode-link/)
for these four. This leaves a same-build gap. The incoming 153-byte
wrapper matches outside fields, but the other rebuilds at 143 vs 308.
Neither wrapper receives credit. The parent switches, nested helper
operands and whole-ELF layout remain open. No gate change. Next
resolve the borrowed writer's missing wrapper error and growth paths.
