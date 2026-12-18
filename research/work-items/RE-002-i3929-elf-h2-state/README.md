# RE-002 #3929 · State table behind the h2 transition event

RR04 ELF integration, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `ba15aced08c0544839c629daa7b1cb07e124d3db`. Static partial
comparison of h2 0.3.26 and Rust core. No gate or window changes.

## Observation

The [store lookup study](../RE-002-i3929-elf-h2-store/) resolved the
second event of Counts::transition_after at 0x17a1950. The first
uses the same lookup inline. Its four PC32 operands reach one 24-byte
callsite at 0x64f18b8 and its interest byte. Metadata 0x6419408 points
back at +64. Both structures match the compiled file bytes. The line at
+12 is 211 in src/proto/streams/counts.rs. The 124-byte template at
0x432ad6 has seven format arguments. RDI at 0x17a1d4c points to
RSP+0xc8. Its one message goes through table 0x6418ca0, the same
Value implementation as the second event.

| Argument at RSP | Pointer source | Method |
| --- | --- | --- |
| +0x40 | stream +0x114 | 0x17a2380 |
| +0x50 | stream +0x50 | 0x17a24b0 |
| +0x60 | RSP+14 decimal | 0x17a0900 |
| +0x70 | RSP+15 decimal | 0x17a0900 |
| +0x80 | stream +0x88 | 0x1689420 through 0x64df6c8 |
| +0x90 | counts +0x28 | same |
| +0xa0 | counts +0x18 | same |

On the successful lookup path the byte at RSP+14 is one if the
state byte is below six, the pending queue word is zero and the
buffered word at +0x88 is zero. The other branch clears it.
RSP+15 gets the low byte of the queue word XOR one. These agree
with is_closed and pending_send_empty in the compiled source under
the valid queue representation. Counts +0x28 and +0x18 correspond
to num_recv and num_send. These names and types are inferences.
The checker follows the enabled, nonempty field path, verifies the
lookup tests, both boolean producers and the common stack stores.
It assumes valid Rust input, SysV register preservation and normal
return. It does not prove reachability or behavior for invalid tags.

## Formatter chain

State Debug at 0x17a24b0 names State and inner and passes RELRO
0x64196f8 to DebugStruct::field via 0x64dfad0. The table's method
slot at +24 selects 0x17972c0. Its first byte load, unsigned subtract
and conditional move select index six for bytes below six and
byte minus six otherwise. For the observed variant encodings the
compiled PC32 addends in the 28-byte table give these destinations.

| Tag | Arm VA | Label | Literal VA |
| --- | --- | --- | --- |
| 6 | 0x17972f7 | Idle | 0x459ffc |
| 7 | 0x1797448 | ReservedLocal | 0x486144 |
| 8 | 0x1797395 | ReservedRemote | 0x486151 |
| 9 | 0x17973b1 | Open | 0x45a194 |
| 10 | 0x1797313 | HalfClosedLocal | 0x48616a |
| 11 | 0x179746e | HalfClosedRemote | 0x452300 |
| 0–5 | 0x1797526 | Closed | 0x486179 |

The checker subtracts the field offset from each object label addend,
then encodes the resulting code offset relative to 0x485b8c using the
observed FDE base. All seven signed dwords match at this placement.
Each target starts an instruction and its first RSI literal and EDX
length agree. A four-byte shift of the table fails. This comparison
uses target addresses and earns no raw placement credit.

Open uses local table 0x6417a20 with 51-byte Peer Debug at 0x1797c10
and remote table 0x6417a40 with 54-byte reference Debug at 0x1797730.
Their different sizes reject substitution despite shared Streaming
and AwaitingHeaders literals. Closed reaches 0x1797770 through two
calls, one with the PadAdapter table at 0x64078f8. Error, EndStream
and ScheduledLibraryReset all have matching labels. Further direct
calls agree with compiled reference formatters at 0x17a20f0 and
0x17a48d0 outside their relocation fields.

## Comparison and limits

[offline.log](offline.log) includes the raw event instruction ranges,
stack map, method destinations, table bytes and slots, switch, literals,
body hashes, offsets, relocation kinds and addends. All addresses are
ELF VAs. Subtract 0x1000 for code, 0x2000 for GOT and RELRO, 0x3000
for mutable data, zero for literals. Body and frame rows use the store
packet format. Stack map uses symbolic bases -0x10000 for RSP,
-0x20000 for stream, -0x30000 for counts.

The ten FDEs beyond the sibling comparison agree at 2,419 of 2,745
bytes raw and 2,405 of 2,405 outside compiler four-byte fields.
All ten are relocation-qualified, zero raw. Each passes the sibling
unwind comparison and rejects a first-byte change and truncation.
The five state-related formatters reference 161 distinct matching
literal bytes including shared punctuation. The table paths and
helper references do not imply uniqueness of shared code or a full
link. The caller, PadAdapter and StreamId are excluded from the ten.
The additional event brings the combined single-message witness count
to 886 of 912. The remaining 26, including 0x64f1c30 in 0x151d0f0,
and the deeper error formatter operands are still open.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc and Cargo 1.95.0.
First run the [store packet replay](../RE-002-i3929-elf-h2-store/README.md)
with its pinned lock, remapping, release ThinLTO and two build trees.
The checker replays it and requires an identical log before using
its object index and helper comparisons. No target or client execution.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-h2-state
for d in A B; do
  python3 -B "$p/check.py" "work/thin12$d" >"work/state12$d.log"
  cmp "$p/offline.log" "work/state12$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
