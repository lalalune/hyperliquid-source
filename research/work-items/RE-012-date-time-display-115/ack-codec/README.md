# RE-001 #3906 Foundation • tracker codec selection and binary acknowledgements

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 5f80b1e6a0a1eff6153b7b63d88fdacab6c78319. MIT implementation
src/node115-date-time-display/src/ack_codec.rs. compiler.hex retains
the original Wave 4 mime compiler evidence under MIT OR Apache-2.0.
See RE-002-node115-thinlto-wave4-census/licenses.json and census.json.

## Evidence

Change types: non-ui

Proof of change: RE-015-alert-tracker-init-115 left the comparator and
codec grammar open. The previous document reader only consumes JSON.
The new entry accepts already-read bytes and an expanded Linux path.
[offline.log](offline.log) retains five complete ELF text FDEs (file
offset VA minus 4096), decoded instructions and 16 mutated edge checks.

0x15037ac scans backwards for the last dot. A dot at the start falls
through to text via 0x15037b8. The length-three comparison at 0x15037cc
uses rmp from 0x4659e5. 0x159fda8..de folds only ASCII capitals via
unsigned subtraction of 65, range 26 and bit 5. A zero result selects
the text read and 0x1574d70. For binary success 0x1503908..26 initializes
two pointer/length pairs, no pending marker, depth 32 and a zero flag.
0x1503943 passes BugAlertAcks (12 bytes at 0x4659cb). Discriminant 9
returns the vector directly without a trailing-input check.

The binary decoder tests the special extension name, bypassed here by
length. 0x14a0520..55 decrements the depth at +34, rejects zero, then
calls the array visitor. At 0x151c727..55 initial capacity is capped at
0x6666 records, each allocated as 8 times 5 bytes. Growth uses the same
0x64e0060 slot as ack-batch. 0x151c7d7 calls the record decoder. Its
overlapping constants at 0x14af480 and 0x14af491 identify code_location.
0x14af66a compares last_seen_before at 0x456640. These observations and
the shared vector result support the newtype and Serde interpretation.

## Reproduce

From repository root with work/ available

```bash
set -eo pipefail
p=research/work-items/RE-012-date-time-display-115/ack-codec
python3 "$p/static.py" | diff - "$p/offline.log"
python3 "$p/replay.py" | diff - "$p/test.log"
python3 "$p/place.py" | diff - "$p/placement.json"
```

Runtime logs: [test.log](test.log) uses ack-document's offline locked
build with src/node-runtime rmp-serde 1.3.0 and rmp 0.8.15. Two identical
rustc 1.95.0 objects, -O, overflow checks, unwind, inline threshold 135.
Chrono bench cfg and unused error payload warnings. No captured execution.

Test results: hand-encoded array and reverse-field map versus JSON records,
all eight cases of the suffix, eight text routes, 664 truncations,
4096 trailing-byte cases, capacity through 26215 and nested ignored arrays
either side of the depth limit. 162816 assertions exercise scalar and
vector boundaries. The comparison shares timestamp logic with JSON.
Path expansion, IO, exact error contexts and full binary grammar including
extension types remain unresolved. Next validate timestamp handling on
non-string MessagePack markers through 0x14b1920.

## Compiler comparison and controller handoff

[placement.json](placement.json) resolves the existing Wave 4 comparison
at 0x159fca0..0x159fde1. compiler.hex is its raw 321 bytes from offset
51404 of bodies.bin. The original three PC32 records have addend -4.
At offsets 32,40,48 the target loads vectors from 0x454f70,0x4522d0,
0x456a60 (rodata file offsets equal VA). Each is independently reproduced
by the new Rust comparator's corresponding compiler constant. The census
does not preserve original symbol-to-pool bindings. Placement infers these
destinations from the three RIP references checked against matching data.
Each mutated displacement or literal fails. No masks. Existing compiler
candidate 309/321 raw, 321/321 after placement. Consider upgrading that
row only, with no new covered bytes or crate ownership inference.

The independent Rust build is separate. After identical placement it
matches 317/321 with offsets 23..25 and 153 differing (loop counter).
No whole-loader comparison, new window or gate requested.
