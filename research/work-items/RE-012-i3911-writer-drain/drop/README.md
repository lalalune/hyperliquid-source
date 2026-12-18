# RE-012 #3911 | Which destructor runs on each writer replacement path?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6bb61e8ad7 includes the [unified report](../unified/) at 55324daf4e. Addresses below
are ELF virtual addresses. The bounded comparison covers the destructor
reached from the drain and the file helpers shared with the output path.

## Observations

The drain at 0x47718a0 calls [0x4770570, 0x4770645) at 0x4771a80.
The first three calls in that function use the same accessor 0x14c3950,
flush 0x1533e80 and error destructor 0x14c4d00 as the drain. After the
error test, the comparison at 0x477059f tests the word at offset 24.
Signed overflow skips the buffered file. Otherwise 0x47705ac calls
[0x4779700, 0x47798ba) with the address of that word. The next two
indirect calls use deallocation slot 0x64df4a0 and close slot 0x64dfe78.
At 0x47705ce both paths test the first word before freeing the path.

The four LSDA rows distinguish three exceptional exits. An unwind
from +12 through +44 goes to +167 and calls [0x4770030, 0x4770097)
at 0x477061e. This helper repeats the presence test and calls 0x4779700
at 0x4770046. An unwind from the normal buffered drop goes to +133 and
releases storage and the descriptor without retrying that drop. A second
unwind at +174 goes to the terminate path at +207. The 29 bytes through
the action and filter agree across links, as do the outer CFI programs.

### Cold write and retry

The 171-byte writer at 0x14c37f0 calls through 0x64e0010 at 0x14c3882.
It selects [0x1533d60, 0x1533e75) for input at least as long as the
remaining space. The unsigned branch at 0x1533d84 skips the shared
0x1533e80 flush on equality. A nonzero flush result returns immediately.
At 0x1533d9a an input shorter than total capacity goes to memcpy, while
equality with capacity takes the direct file path. The latter sets
byte +24 before checking for zero length and reads the descriptor at +28.
Calls through 0x64dffc0 and 0x64dffc8 resolve to write and __errno_location.
A short positive write advances the cursor. The underflow check at
0x1533e01 leads to the slice panic with std/src/io/mod.rs line 1881,
column 36. Zero progress selects the error at 0x6400488. On errno 4 the
call at 0x1533e37 releases the error through [0x15be1a0, 0x15be271)
and retries without consuming bytes. Other errors return through the byte
clear at 0x1533e43. The cold body has no LSDA.

## Separate file module and controls

[build.py](build.py) places the record writer and the non-generic flush
in the file module. It retains addresses of the accessor, both flush
methods and two destructors for compilation. The report calls that flush
during conditional output and the Rust destructor calls it on release.
This reproduces a separate inlined flush loop inside the 442-byte
BufWriter destructor. The earlier unified build emitted a 456-byte
outer destructor. These source boundaries are a compiler hypothesis.
The original Rust hierarchy and historical flags remain unknown.

A transparent Stream delegates write and flush to File. Using the
standard Write::write_all default on Stream keeps this specialization
local to the location crate. Retaining its address in the outer module
recovers the separate retry cleanup call and the same flush destination
as the drain, destructor and record writer. The Stream type and method
roots are compilation hypotheses. This comparison establishes neither
the original wrapper type nor behavior for other Write methods.

* Two links agree on 22 distinct full FDE and symbol comparisons. Of
  6,060 bytes, 5,450 agree raw and 5,392 of 5,392 outside 167 four-byte
  .rela.text PC32, PLT32 and GOTPCREL fields agree. Only 0x167e030 is
  raw-equal. The new outer comparison is 165/213 raw and 161/161 outside
  13 fields. The cold helper is 250/277 raw and 245/245 outside eight
  fields. Native errors 0x1538380, 0x15be1a0 and 0x14c4d00 differ in
  their operands but share one linked body. Count only 0x14c4d00. This set overlaps earlier packets.
* [check.py](check.py) follows the drain rather than selecting among
  same-size optional drop symbols. It checks section addends, import
  names, repeated destinations, constants and panic sites using the
  [lazy](../lazy/) and [flush](../flush/) specifications. It rejects
  each low-bit mutation in the outer body and both one-byte size changes.
  Swapping either destructor destination passes the masked test alone
  and fails the binding test. Moving record output out of the inner module
  or omitting the three method roots yields a 566-byte accessor vs 354.
* The File control emits 565 bytes at the cold edge. Keeping Stream
  without the direct method root emits 291. Both retain the record
  call through its GOT slot. The checker rejects four redirects in
  the 277-byte build, including a change from 0x15be1a0 to the
  relocation-compatible 0x14c4d00. It checks both static objects and
  the shared import slots. The [sysroot comparison](../../RE-002-node115-sysroot-imports-link/)
  already covers the dependency separately. No new dependency credit.
* [records.json](records.json) retains raw inputs, exact fields and
  bindings, CFI and LSDA rows. The first comparison table in [offline.log](offline.log)
  lists VA, length, raw equal, equal outside fields and field count.
  Repeated parent checks are excluded from the total. The parent CIE
  comparison excludes personality placement. The target at 0x4779700
  and the link for 0x14c3ac0 each have four extra trailing DW_CFA_nop
  bytes. These differences are preserved.

## Direct record output and shared cleanup

The file module above preserves the destructor but changes the frame
0x47744e0 from 791 to 816 bytes. Its record call at +601 goes through
a GOT slot. In #115, 0x4774721 uses a five-byte call to 0x14c37f0.
The [previous direct build](../unified/) instead emitted a 456-byte
writer destructor against 213 native bytes.

The connected build places append and flush on the file type and keeps
write_record in the report. ThinLTO inlines both methods into the
171-byte record function. The report retains the address of
serde_json::to_string for Event, and its numeric module retains cleanup
of Result<Vec<u8>, serde_json::Error>. These compilation roots affect
code placement. They do not imply either address was taken in #115.

* Without the string root the record call is direct but the frame
  is 815 bytes. Its +102 operand reaches the 316-byte collect_str.
  With both roots the +82 operand again reaches the 336-byte Chrono
  serializer [0x4779470, 0x47795c0). The +578 displacement points
  directly to the record writer. All 14 fields bind, with 744 of
  791 bytes equal raw.
* Without the Vec result root, frame length remains 791. The chain
  from frame +341 through 0x4776230 +1063 and 0x4771750 +76 reaches
  a 393-byte integer writer against 492 at 0x4777ad0. Both controls
  save the actual source and target bodies with the traversed fields.
* With both roots, the drop, record and drain reach one accessor, one
  flush loop and one error cleanup. The normal and exceptional buffered
  drops reach the same 442-byte function. Its +156 and +335 operands
  and the timestamp cleanup edges reach the same 206-byte 0x4779250
  counterpart. Moving any of the 60 reached functions by one byte
  fails the destination check. The record GOT edge also binds the
  277-byte writer. Its retry target shares a linked body with two
  other native error functions.
* The last table in [offline.log](offline.log) lists target VA, source
  VA, extent, raw equal bytes and field count. The two connected links
  reproduce 61 distinct source and target FDE pairs, 19,240/20,931 raw
  bytes and 19,055/19,055 outside 469 four-byte fields. Four functions
  (0x4779240, 0x4778550, 0x167e030 and 0x14c4a40) agree raw. The other
  57 agree outside those fields. The first table overlaps this set.
  Native destinations 0x4787e90 and 0x14cac50 share a linked body,
  as do the three error destinations above. Two CFI programs differ
  by trailing padding, at 0x4779700 and 0x162a9a0.
* Grouping by instructions and relocation offsets gives two more
  twin pairs, 0x14c4d00 with 0x4775060 and 0x14c2030 with 0x14c3f80.
  Keeping the lower VA of each gives **59 distinct implementations**,
  19,011/20,670 raw and 18,826/18,826 outside 461 fields. The checker
  retains both physical edges of each pair. No registry credit is added.

## Constructor and late initialization in the same link

The drain's displacement at +473 selects slot 0x64e0020. The call
constructs the replacement before the +481 displacement calls the
old writer's destructor. The [Foundation probe](../../RE-001-node115-foundation-stream-open/)
already compared a flat construction result. Here the result is the
operational writer consumed by the drain. In the connected profile
the gate belongs to the object whose destructor flushes. The scratch
base exposes the gate fields for construction. Compile-time offsets
check the 80-byte object, path at 0, optional buffered stream at 24,
interval at 56 and empty timestamp at 64. The compilation roots move
to the report. Placing open in the same module as the accessor lets
the two share a single optional buffer destructor.

* [0x14c3b30, 0x14c3c86) has 279/342 bytes equal raw and 278/278
  outside 16 fields. Its 48-byte LSDA at 0x172c40 agrees byte for byte.
  The Once call at 0x14c3c1b can unwind to 0x14c3c26. The path release
  precedes the call at 0x14c3c3f. Its displacement at +272 and the
  accessor displacement at +204 select **the same 0x14c48d0**.
  Neither enters the completed writer's flush. Redirecting +272 to
  0x4770030 or 0x4770570, or exchanging the two vtables at +165 and
  +214, passes masking alone and fails explicit operand validation.
* The constructor reads a 16-byte lazy cell at 0x64efce0 through
  0x64e0030. Its state is initially 3. The relocation at offset zero
  selects [0x14c4770, 0x14c48cd). The scratch rate crate reuses the
  MIT [named initializer](../../RE-001-node115-foundation-stream-period/main.rs)
  from Foundation. Only the cell becomes public. The initializer
  releases the failed environment lookup before returning 60 seconds.
  Successful lookups parse the string and require a finite nonnegative
  value. Both default loads, both failure locations, the parse error
  vtable and the 20 LSDA bytes including padding agree in the stated
  comparison. The initializer has 289/349 raw and 289/289 outside
  15 fields. The period probe tests are separate from this static link.
* The graph follows the error and Once tables at 0x63f8e80 and
  0x63f8d30, the parse and kind tables at 0x63f8e60 and 0x63f8670,
  and all six table methods. Once at 0x5c87d50 masks the state with
  three at +322. The four signed offsets at 0x947eac resolve to
  +0x11a, +0x156, +0x1d7 and +0x132 in both builds. The 540-byte body
  matches outside ten fields. Its syscall and errno imports are bound
  by name. The 82-byte Result unwrap and 20-byte cleanup panic also
  match outside their relocation fields.
* Data placement remains different. The constructor and initializer
  use a single 43-byte diagnostic at 0x4649ca in the node. Both linked
  copies at 0x2964a and 0x29ee3 compare exactly. The checker preserves
  the split and rejects any other split among direct operands.
  Scratch source sites are checked at their actual unwrap expressions.
  The native sites in base/src/liner.rs are line 28 column 38, and
  line 17 columns 74 and 84. Source path strings and positions differ.
  The rotation callback uses a section-relative .text addend, checked
  against its actual symbol. The earlier rotation still replays.

## One cadence decision for both writers

At 0x47718a0 +49 and 0x14c37f0 +81 the displacements resolve to the
same GOT slot 0x64e0008. Its target [0x154ce40, 0x154cfe0) is 416
bytes. The separate file build emits a 346-byte FlushGate::tick.
The connected build recompiles node115-base in scratch space with the
[ordered Sample expression](../../RE-012-node115-utc-cadence-order/)
from src/net-utils/src/ip_semaphore.rs. It keeps the existing borrowed
NaiveDateTime API and copies the current sample, interval and previous
sample in that order. The gate stores now only on the first sample or
when previous + interval is strictly earlier. Three independent tests
exercise equality, rollback, calendar and duration overflow, conversion
rounding and configuration errors.

The linked gate has 392/416 raw and 392/392 outside six fields. Its
three calls use slots 0x64e0f70, 0x64e0f78 and 0x64e0aa0. The three
remaining operands resolve to the same maximum timestamp at 0x4679d0
with offsets 0, 8 and 4. Following the slots gives these comparisons.

| Target | Linked role | Raw equal | Outside fields |
| --- | --- | --- | --- |
| 0x15ed960 | duration_from_seconds | 522/545 | 521/521 |
| 0x162a9a0 | NaiveTime::overflowing_add_signed | 306/354 | 306/306 |
| 0x16290d0 | NaiveDate::add_days | 508/556 | 508/508 |

The checker compares the four f64 constants, the 401-byte YEAR_DELTAS
and 400-byte YEAR_TO_FLAGS arrays, and the Chrono panic location suffixes,
lines and columns. Absolute vendor prefixes differ. The 0x162a9a0 link
has four additional DW_CFA_nop bytes. All four routines have no LSDA.
The round and panic slots bind to named functions but their bodies are
outside this comparison. The arithmetic was reconstructed in earlier
packets. This result connects those bodies to both report calls and
does not claim new registry coverage.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0 (59807616e1), LLVM
22.1.2, Python 3.12.3 and GNU binutils 2.42. Locked offline dependencies,
16 base, 1 rate, 2 location, 7 report and 16 driver units, opt-level 3, overflow checks,
ThinLTO and --emit-relocs. Only the independent Rust tests execute.

~~~sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
p=research/work-items/RE-012-i3911-writer-drain
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x14c3b30 --stop-address=0x14c3c86 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x14c4770 --stop-address=0x14c48cd artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5c87d50 --stop-address=0x5c87f6c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x154ce40 --stop-address=0x154cfe0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x47744e0 --stop-address=0x47747f7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4779700 --stop-address=0x47798ba artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4770570 --stop-address=0x4770645 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x14c37f0 --stop-address=0x14c389b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1533d60 --stop-address=0x1533e75 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x15be1a0 --stop-address=0x15be271 artifacts/node/115/hl-node
python3 -B "$p/lazy/build.py"
python3 -B "$p/unified/build.py"
python3 -B "$p/drop/build.py"
python3 -B "$p/drop/check.py" >work/drop-3911.log
diff -u "$p/drop/offline.log" work/drop-3911.log
(cd "$p/drop" && sha256sum -c MANIFEST.sha256)
~~~

## Remaining gaps

The two unmatched helpers retained in records.json are ensure_dirs
0x15020f0 (209 linked vs 210 native) and the environment lookup
0x5c9a340 (519 vs 489). Neither contributes aligned bytes. Next
resolve the directory helper's parent-path and error closure calls.
The report covers only part of transport and includes shared functions
already measured by other packets. Allocation, remaining callees and
callers, vtables beyond the checked slots, dynamic relocation layout,
personality placement and whole-image identity remain open. No
registration or gate change.
