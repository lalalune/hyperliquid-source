# RE-012 #3911 | From the delay drain through JSON to the record writer

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference e63905d80d plus the parent drain, delay table and sibling
sequence packet. All addresses are ELF virtual addresses. Static analysis
only. The controlled compiler drivers never run.

## Evidence

The [parent](../README.md) used an opaque write boundary. This link
replaces it with [event serialization and buffered output](event.rs).
It also replaces the clock, tick, rotation and stream preparation
stand-ins. The report uses Chrono, the existing node115_base flush
gate, directory preparation and calendar helpers, and a local projection
of the [stream](stream.rs). The directory guard, registration, state
construction and runtime control of the extra flush byte remain unmodeled.

The checker follows the target callback through 0x64e70a0 to 0x47718a0.
It follows the rebuilt drain's field at +596 to the JSON frame and
validates the following three direct calls in both frame bodies.
Offsets point at the first displacement byte. These are independent
edge checks across unequal extents.

| Native call | Destination | Native offset | Rebuilt offset |
| --- | --- | ---: | ---: |
| 0x4774634 | 0x4776230 sequence | 341 | 375 |
| 0x4774681 | 0x4775060 error cleanup | 418 | 456 |
| 0x4774721 | 0x14c37f0 record writer | 578 | 599 |

At 0x14c3819 the incoming length is compared to capacity minus used
bytes. The unsigned branch at 0x14c381c includes equality. Only a
strictly smaller record uses memcpy at 0x14c382b and advances the
used count directly. The other path calls through 0x64e0010 to
0x1533d60. Its success branch and its error cleanup both reach
0x14c3838. That block tests the gate at stream +56 using the same
0x64e0008 slot as the outer drain. On a true result, 0x14c384c calls
the lazy accessor again before 0x1533e80. The error from flushing
and the error from writing both use 0x14c4d00. The model interprets
this as write_all with a discarded error, followed by an independent
flush decision. It makes no durability claim.

## Comparison and controls

[build.py](build.py) reuses the locked dependencies and pair traversal
of the [sequence packet](../sequence/README.md). It compiles the
location and report libraries with two and sixteen codegen units, then
links a sixteen-unit driver using ThinLTO, opt-level 3, overflow checks
and --emit-relocs. Different absolute source paths initially changed
the rotation helper's operands and B-tree string addresses. Remapping
the two build directories to the same source prefix makes the records
reproducible without masking those differences.

| Target | FDE bytes | Literal equality | Equal outside fields |
| --- | ---: | ---: | ---: |
| 0x47718a0 drain | 1305 | 1210 | 1205/1205 |
| 0x476be20 table | 332 | 298 | 292/292 |
| 0x1546570 rotation | 387 | 351 | 347/347 |
| 0x4776230 sequence | 2988 | 2908 | 2888/2888 |
| 0x4771750 delay fields | 326 | 298 | 290/290 |
| 0x14c37f0 record | 171 | 148 | 139/139 |
| 0x4775060 error | 209 | 189 | 189/189 |
| 0x14c3950 lazy writer | 354 | 315 | 310/310 |

[check.py](check.py) invokes both parent checkers from the actual
drain edge. The clock and gate symbol expectations change to Utc::now
and FlushGate::tick. All target addresses and slots stay fixed. The
record and error comparisons additionally verify eight and five
four-byte .rela.text fields respectively, their PLT32 or GOTPCREL
types, addends and destinations. The check rejects one bit flipped at
each byte, including the displacement fields, plus either one-byte
extent change. Both CFI programs agree under the parent personality
displacement exclusion. The record has no LSDA. The error agrees
through its 14-byte call-site table with two rows. The frame's error
and the drain's 0x14c4d00 share a single source body. Their distinct
native placements remain unresolved. No new registration, duplicate
credit or identity gate request.

The call through 0x64e0f80 reaches 0x1546570. Passing the directory
as a borrowed str to the daily and hourly formatting functions recovers
the reference to the two-word slice on the stack. The first attempt
using a reference to the String emitted 366 bytes. The direct-format
control binds the slice inside each branch and calls format! there.
It emits 387 bytes but differs at 51 non-relocation positions. The
checker follows both variants from the drain. In the matching version
it verifies all ten displacements, including the daily template at
0x43aa84, hourly template at 0x43ab07 and the two uses of the
directory formatter at 0x15ebba0. It checks the Day and Hour callbacks
through 0x64e0b68 and 0x64e0b70 and the calendar and format_inner
slots. The callbacks themselves remain outside this comparison. The
rotation CFI agrees and neither body has an LSDA. All 387 single-bit
controls and both length changes fail.

## Results and limitations

[Records](records.json) retain source bytes and raw differences,
including unequal helpers. The frame is 813 vs 791 bytes. The clock
is 264 vs 261, gate 346 vs 416, preparation 263
vs 342, writer drop 456 vs 213, flush 325 vs 346, cold write 565 vs
277 and sized free 152 vs 165. Numeric entries are 806 vs 492 and
610 vs 384. The collector and stream matches do not validate the
intervening frame. Its other calls, transitive data, vtables and global
placement remain open. Next isolate Chrono's timestamp entry in this
link while retaining the two real gate calls and the pair sequence.

## Offline replay

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, GNU objdump
2.42. From the repository root, reproduce [offline.log](offline.log).

~~~sh
p=research/work-items/RE-012-i3911-writer-drain/joined
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x14c37f0 --stop-address=0x14c389b artifacts/node/115/hl-node
python3 -B "$p/build.py"
python3 -B "$p/check.py" > work/joined-check.log
diff -u "$p/offline.log" work/joined-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
