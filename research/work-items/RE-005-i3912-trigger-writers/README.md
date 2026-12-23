# RE-005 #3912 · Order trigger fields in two MessagePack writers

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 99dbb52ccc with the vote-text-maps probe from this lane.
Which Trigger implementations are reached from the OrderTypeWire field
writers? Two relocation-qualified first-party windows. No gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Python 3.12.3, pyelftools 0.33 and GNU binutils 2.42. Use fresh directories.
Compile only. No probe, node or visor execution.

```sh
p=research/work-items/RE-005-i3912-trigger-writers
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash research/work-items/RE-005-i3912-vote-text-maps/build.sh work/strings144$i >work/strings144$i.log 2>&1
    bash "$p/build.sh" work/strings144$i work/both144$i >work/both144$i.log 2>&1
done
python3 -B "$p/census.py" work/both144{a,b} >work/trigger-replay.log
diff -u "$p/offline.log" work/trigger-replay.log
python3 -B -m unittest tests.test_vendored_p20_rmp_115 tests.test_action_wire_i3912_serializers_rmp0814_115
```

Recording used --record and then --register via upsert_windows in
fp-action-wire.json, followed by make catalogue. [build.sh](build.sh)
uses the locked RE-010 rmp 0.8.14 harness dependencies staged by the
vote probe. Only the rlibs and proc macros are needed. It rebuilds
rmp-serde 1.3.0 in work/ with its fallible buffer visible, then compiles
[trigger.rs](trigger.rs) with ThinLTO, eight units, overflow checks
and opt-level 3. The Trigger conversion and wire struct follow the MIT
src/node115-alt-trading-action-serialize/src/types.rs model. These are
probe choices. The historical source spelling and build flags are unknown.

## Evidence

Original ELF VAs, ends exclusive. [census.py](census.py) rechecks both
complete parent comparisons from RE-010-alt-action-serializers and finds
the Trigger symbol's relocation in each. Both incoming edges are tail jumps.

| Parent | Jump and bytes | Target FDE | Raw equal | Outside fields |
|---|---|---|---:|---:|
| 0x520c170 | 0x520c318 e96317f8ff | 0x518da80..0x518ddf9 | 838/889 | 825/825 |
| 0x520c810 | 0x520c908 e9d317f8ff | 0x518e0e0..0x518e364 | 575/644 | 564/564 |

Both load the byte at input +8, the word at +0 and byte at +9 before
calling 0x41c57f0 with the word. The owned writer tests output +0x1b
for named fields. The 0x83 and 0x93 markers select a map or array of
three. Inline stores at 0x518db32, 0x518dba6 with 0x518dbb4, and
0x518dc09 spell isMarket, triggerPx and tpsl. The second writer tests
output +0xb, calls 0x57ce100 or 0x57ceba0 with 3 and uses the same
three literal keys. Its last value branches on input +8 and references
tp at 0x93a3ac for zero and sl at 0x93a3ae otherwise. The Rust model
uses a two-variant enum there, a bool at +9 and a u64 price at +0.
The decimal scale and valid price range are model assumptions here.

## Implementation and comparison

Inlining Tpsl returned 976 and 656 bytes. Keeping it out of line yielded
889 and 671. The former calls 0x5a23020 at 0x518dc25. Its 333-byte
Tpsl callee matches outside all four calls to reserve in the same build.
That body already belongs to orderbook and receives no additional credit.

For the borrowed fallible writer, propagating the result with ? in each
unit-variant arm kept two distinct write_str calls. With the ordinary
bool guard the resulting 644-byte body still differs at offsets 282 and
283 (41 80 7e 0b 00 74 1e at +278). Comparing the converted bool to one
in the staged SerializeStruct implementation yields the target bytes
41 80 7e 0b 01 75 1e. Both forms agree on valid Rust bool values.
The two successful bodies come from different builds. Each repeated
with the same bytes and comparison records.

[census.json](census.json) retains the raw differences, hashes, control
and 36 four-byte object relocations with addend -4. PLT32 calls,
GOTPCREL deallocations and PC32 literal references are checked individually,
including the target dynamic binding for 0x64df4a0. No other masks.
[offline.log](offline.log) records the 16 CFI rows and full 20-byte LSDA
per function per build. Both length changes and all 1,533 single-byte
XOR-1 target mutations failed the fixed-byte and destination checks.
The two distinct compiled bodies in bodies.bin contribute 1,413 raw
equal and 1,389 fixed bytes. Neither is fully raw equal.

## Remaining gaps

Marker conversion, reserve and finish_grow agree outside their fields.
The local write_str bodies are 532 versus 650 and 1,270 versus 1,201.
The map and array helpers are each 713 versus 735. For all four,
the verifier independently checks the previously linked bytes and 35
operands in RE-002-node115-rmp-encode-link. The decimal model gives 565
versus 915 bytes. Deallocator body, unwind runtime, recursive helper
closure, data placement and linked ELF identity remain open. No vtable
dispatch was needed in these bodies. Next trace the 0x41c57f0 conversion
with the quantity owners and compare the missing decimal checks.
