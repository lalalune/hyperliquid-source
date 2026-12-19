# RE-012 #3911 · Distinguishing the request and verified-IP reports

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 384836c2c7. All addresses are ELF VAs, ends exclusive. Static only.
The [inventory](../RE-012-node115-transport-function-inventory/README.md)
leaves two 947-byte report rows open. Do their 521-byte callers identify
which payload is passed by reference?

## Observations

| Producer call | Label | Clocked caller | JSON writer | Payload call |
|---|---|---|---|---|
| 0x2424156 | Registering request | 0x2d4e520..0x2d4e729 | 0x25ec850..0x25ecc03 | 0x27860c0 |
| 0x4fac4c0 | marking node_ip as verified | 0x4e40010..0x4e40219 | 0x50e9340..0x50e96f3 | 0x5a2ff40 |

[Records](records.json) retain each producer's label load through call,
all four target and compiler bodies, every relocation, transfer destinations
and the exception records. The first producer loads 19 bytes at 0x5ee2a2
and stores r13 at rsp+112 after the slice at rsp+96. The second loads
27 bytes at 0x919921 and stores ebp at rsp+32 after the slice at rsp+16.
These are selected calls, without an exhaustive caller claim.

At 0x2d4e685 and 0x4e40175 the clocked functions pass a timestamped
record into the respective JSON writer. In both, the string occupies
+16/+24. At 0x25ec95f the first row loads the pointer at +32. The
serializer reads keys `after_round` and `until_block_hash`. At 0x50e946a
the second row takes the address of +32. Its serializer uses the key
`Ip`. All three key references and lengths are checked against the ELF
and corresponding Rust object literals. In both paths successful JSON
encoding leads to LF and 0x14c37f0. The error path releases the partial
buffer and the error without that call. The labels describe an attempt.
No delivery, file update or later successful verification is inferred.

## Implementation and comparison

[Events](events.rs) instantiate the repository's
[clocked records](../RE-008-node115-clocked-consensus-records/fields.rs)
and [gossip IP](../RE-001-node115-residual-gossip-writers/extra.rs)
in a single probe. The source models a borrowed query and an inline IP.
The static lifetime is for compilation only. Both descriptors have size 24.
The [build](build.sh) adapts the clocked records build with its existing
serde_json decimal adapter, chrono 0.4.38, itoa 1.0.11, serde 1.0.229 and
serde_json 1.0.154. It obtains tikv-jemallocator 0.6.0 from the locked
line-writer probe. Two fresh directories produced identical records.

* Both caller STT_FUNCs are 521 bytes. Raw equality is 478 and 479.
  Both match 477/477 outside 11 four-byte PLT32 or GOTPCREL fields
  with addend -4. The check follows all 22 fields, including relative
  GOT values, the PLT import, the distinct Liner drops and distinct
  JSON referents. The 24-byte exception tables agree. Caller CFI agrees
  excluding links, PC, LSDA address and trailing zero padding.
* The two JSON functions remain 965 against 947, as in the earlier
  [nested tuple investigation](../RE-001-node115-foundation-status-line-writers/README.md).
  No aligned comparison or byte credit. Each Rust body has 230 instructions
  against 226. Two extra nine-byte reload pairs fetch r12 from rsp and
  rsi from r12+16. They begin at source offsets 198 and 284 for the query,
  198 and 280 for the IP. [The diagnostic](compare_pairs.py) pairs the other
  instructions in order. It checks every non-transfer byte, 30 local branch
  destinations and 20 calls per row at their respective offsets. It checks
  all six LSDA ranges and landing pads per row by instruction boundary.
  The CFI advance after the prologue is 418 versus 400. These are structural
  observations about unequal bodies. Neither body is edited for comparison.
* Replacing just the inline IP with a reference leaves both caller bodies
  unchanged. The IP frame then has the same unrelocated bytes as the query
  frame and fails the IP instruction comparison. Caller bytes alone cannot
  distinguish the records. Further controls reject swapped siblings, short
  and long bodies, all 1,042 single-bit caller mutations and 40 redirected
  row operands.

Both callers are already registered copies. The new direct builds and the
two rows add zero windows and change no gate. The inventory allocation of
these generic liner instances remains provisional. The two escape and
I/O-error drop helpers match outside their own fields. This does not
close their nested calls. Query and NodeIp serializers measure 265/281
and 368/365. Timestamp, reserve, timed append, stream drop, file, flush
and caller error drop differ in extent. Raw gaps are in the edge records.
Allocator internals, CIE personality, full unwind and data placement,
original source types, global state and any indirect users remain open.
Next isolate the optimizer's preservation of the inner tuple writer borrow
through string serialization, with the two different +32 forms as controls.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. The probe uses eight
codegen units, opt-level 3, checked overflow, ThinLTO and PIE. It is never
executed. The [offline log](offline.log) covers both builds.

```sh
d=research/work-items/RE-012-i3911-clocked-pairs
bash "$d/build.sh" work/i85/pb
bash "$d/build.sh" work/i85/pc
python3 -B "$d/compare_pairs.py" work/i85/pb work/i85/pc > work/i85/replay.log
diff -u "$d/offline.log" work/i85/replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
