# RE-005 #3912 · Does the buffered priority reader need another wrapper?

Component action-wire. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF VAs and half-open FDE ranges. Static only. Source reference 92c7224d71,
[family B harness](../RE-002-node115-serde-family-b/harness/) and
[decoder comparison helpers](../RE-005-action-question-1873b30/).
No target or harness execution.

## Evidence

The four registered parent bodies below reproduce with **either** field
definition. Their calls distinguish the candidates. With the original
family B definition of r as Option of Unvalidated of String,
the JSON option call at +1170 selects a 481-byte section for a 257-byte
target. The duration path at +873 has the right size but reaches a
400-byte section for a 344-byte target. Changing String to the existing
FpDecimalString newtype in that field and its JSON build twin removes
both discrepancies. The parent sections keep their family B hashes.

| Reader of buffered content | ELF range | Raw equal |
| --- | --- | ---: |
| MessagePack error, priority | 0x2097210..0x20998cf | 9372/9919 |
| JSON error, priority | 0x2115190..0x2116bc8 | 6281/6712 |
| MessagePack error, gas auction | 0x20affa0..0x20b0e66 | 3481/3782 |
| JSON error, gas auction | 0x20f4fe0..0x20f5b95 | 2723/2997 |

Offsets below address the rel32 displacement. [buffered.py](buffered.py)
follows PLT32 records to definitions by object, section and value or a
unique external definition. It compares the section at the FDE actually
called by #115. The two builds use separate symbol tables. The selected
destinations are explicit in SELECT. The comparison stops at unequal
extents. In particular, a matching copy elsewhere cannot stand in for
the definition named by this caller.

* MessagePack priority +849 goes to 0x200c600 and +1153 to 0x200cd60.
  Both option bodies have the same 248 bytes before relocation.
  At +90 and +127 the first calls 0x2129d10 and the second calls
  0x2121af0. The +47 and +93 calls form the chain
  0x2129d10 → 0x2121af0 → 0x2121060 → 0x200e0c0. All three adapters
  share a 271-byte object hash. Four independent StartFeeTrial calls
  from [RE-010](../RE-010-start-fee-trial-115/calls.tsv) also reach
  the middle adapter. Swapping the option copies passes byte masking
  but skips an adapter. In the control, two different definitions
  reach the comparison at 0x2121af0. One is 666 bytes and the other
  matches 271 bytes but calls a 295-byte reader for the next 271 bytes.
* JSON priority +873 goes to 0x200c020, +1170 to 0x2009c20. Their
  four and two inner calls respectively all reach 0x211eb80.
  Its +84, +138 and +186 reach 0x200df20, a 401-byte string reader.
  Both here and at 0x2121af0 the revised object has two names at
  one definition, for DurationString and Unvalidated of FpDecimalString.
* Priority and gas agree on the optional count. MessagePack +2011
  and gas +1359 reach 0x200d600. JSON +1943, gas +1237 and sequence
  helper 0x21de380 +95 reach 0x200cae0. The next two JSON sequence
  helpers at 0x21de5a0 and 0x21de1e0 confirm the bool and duration
  option callees. These observations support a shared reader. They
  cannot establish all source types erased by optimization.

## Implementation and comparison

[decimal.json](decimal.json) and [control.json](control.json) retain
the section bytes, symbols, masks, call indices into each build's row
array, unwind records for aligned comparisons and per-target metrics.
All four-byte masks come from ELF relocations with their original
addends. A byte-zero flip must fail in every aligned comparison.
The call test uses the actual node displacements. It does not link a
candidate by inserting observed displacements.

In the decimal run 40 of 42 build/target pairs qualify outside relocations.
Across the two error types this gives 37 distinct qualified FDEs with
34 object body hashes, 30,914/33,742 bytes raw equal and 30,730/30,730
equal outside 753 fields. Of 201 selected call sites five lead to
extent misses. The MessagePack drop at 0x21db4e0 is 139 vs 194 bytes
(three calls), even though the JSON definition matches there.
0x200e0c0 is 295 vs 296 (two calls). The control has five extent misses.
No new windows or gate changes. This comparison tests helper identities
within existing coverage and retains the disagreements.

CIE and FDE pointers are placed at the measured node coordinates.
Check both object back-pointers before allowing object offsets to vary
between builds. The second clean build moved the JSON 0x21d8eb0 FDE
from 12856 to 12916, changing its CIE distance. The placed records
agree between builds. For all 40 aligned pairs the CIE and LSDA agree
with #115. At JSON 0x21def40 the object FDE has four extra trailing
zero bytes and a larger length word. All other placed FDEs agree.
The raw differing records are retained.

## MessagePack string reader

A separate build keeps a second caller of String::deserialize from
ContentDeserializer in the library root. The binary takes the address
of that caller. This is a build experiment. The harness caller is
independent of the reader in the votes module. [text.py](text.py)
follows both relocations from 0x2121060 to their object definition.
The other 19 source sections retain their bytes, masks, selected
calls and names. Their aligned unwind comparisons are unchanged.

The control's 295-byte definition ends a release path with a tail
jump. In the new 296-byte definition the bytes at +16 are 49 89 fe
(mov r14,rdi), and the path calls the content drop at +215 and
returns the saved pointer in rax. This is consistent with retention
of the return buffer ABI across units. That compiler explanation
is an inference. [text.json](text.json) records 253/296 raw and
248/248 fixed bytes for 0x200e0c0..0x200e1e8. The object SHA-256
equals the existing [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
section. The FDE, CIE and LSDA agree after placement. The +215
and +278 calls select the previously compared 0x21d8eb0 content
drop, +255 the 0x21df0a0 invalid-type path. A flip in the pointer
save fails. The other two direct calls leave this lane.

Keeping the JSON comparison fixed and using this MessagePack run
yields 38 distinct qualified targets, 35 compiled hashes, 31,167
of 34,038 raw bytes and all 30,978 fixed bytes. The only remaining
extent miss is the MessagePack drop at 0x21db4e0. These counts
replace the earlier run for this experiment and add no registry credit.

## Which cleanup runs on a failed MessagePack read?

The cleanup build enables the existing Untagged use in content::run
for MessagePack as well. This brings in a borrowed-content consumer
alongside the owned reader. The difference from the text build is
one cfg guard. The change is a test of the compiler context. It does
not establish that the node uses this particular untagged enum.

Both clean builds now resolve all three PLT32 fields in 0x2097210
(+4258, +9202, +9283) to the 194-byte definition of the priority
drop. The other 19 sections retain the text build's code, relocation
fields, selected calls and placed unwind records. The JSON priority
reader independently reaches the same target via +3654, +5952 and
+6242. The 194-byte body at [0x21db4e0,0x21db5a2) has 170 raw
equal bytes and 170/170 equal outside GOTPCREL. Its CIE and FDE
agree after placement and there is no LSDA. Five other FDEs in
[0x1400000,0x2624460) also pass the masked body test. Substituting
any of them would change the caller displacements.

MessagePack LSDA ranges [4312,4325) and [8390,8415) land at +9190.
The range [4185,4206) lands at +9271. Both pads save rax in r14 and
pass rsp+0x1d8 to this destructor. The first calls _Unwind_Resume
at 0x63f0a50 after returning from the destructor. The +4258 field
falls outside these pads.

The target tests six capacity words at +16, +40, +64, +88, +112
and +136 from the argument in order. For the first word, neg followed
by jo and jae skips release on the high-bit-only sentinel and zero.
The next five test those constants separately. The 139-byte control
uses a signed nonpositive test. These tests agree for zero, the
sentinel and positive capacities. They differ on other negative
bit patterns, which the comparison does not assume are valid inputs.
The five calls and tail jump load pointers eight bytes after the
corresponding capacity. All six Rust relocations name _rjem_sdallocx.
The target uses slot 0x64df4a0 each time, with R_X86_64_RELATIVE
addend 0x635de30. This checks the shared destination, leaving the
allocator implementation outside the comparison.

[cleanup.py](cleanup.py) checks the call sites and both unwind paths,
flips each guard branch and the final ret, and replays the object
delta in [cleanup.json](cleanup.json). Across the revised MessagePack
and decimal JSON builds all 42 pairs qualify and all 204 selected
calls reach compared definitions. The 38 distinct FDE totals above
stay unchanged because JSON already supplied the drop. No complete
body is raw equal. The JSON 0x21def40 unwind discrepancy remains.

## What do the parent PC32 references select?

[referents.py](referents.py) follows all 145 R_X86_64_PC32 operands
in the four parent sections from the cleanup and decimal JSON builds.
It resolves local section references directly and requires exactly
one exported definition for external names. [referents.json](referents.json)
retains compiled referents and node observations keyed by ELF VA
and displacement offset. The counts include repeated references.

* 20 jump tables have 202 signed entries. Group the compiled section
  by the addends of its incoming references. For each entry, subtract
  its byte offset within the subtable from the relocation addend plus
  symbol value to obtain the branch offset in the reader. All 202 are
  in bounds and agree with the node relative to the actual table base.
  In each reader two tables have identical case destinations but
  different raw words. For example, 0x2097210 +515 selects 0x5de420
  and +620 selects 0x5de3fc. Swapping their raw encodings fails, as do
  omitting the last entry or changing its low bit in every table.
* 50 direct constants and 20 slice records agree, including the
  referenced bytes and lengths. The gas readers both use the ordered
  field list d, s, i, m at 0x643fc08. The field-index diagnostics
  at 0x643fc48 and 0x643e2c8 use exclusive bounds 4 and 9 respectively.
  Nine location references have a real difference. Their recorded file
  lengths are 94 in these builds and 61 in the node. Only the suffix
  src/private/de.rs and the line and column agree. The path prefix
  is excluded. A rebuild can change the source path length.
* 28 references point to 32-byte vtables. The unrelocated slots agree,
  including size and alignment. Record the object method name and the
  target RELATIVE addend at +24. Both field visitors at 0x642ada8 and
  0x6429a68 use 0x292c6b0. The struct visitors at 0x6428648 and
  0x6428508 use 0x292ca90 and 0x292c8b0 respectively. Those method
  bodies lie beyond this lane. An FDE start alone cannot verify them.
* Of 18 function references, four address 0x2d49fb0 outside this lane
  (extent only). Fourteen select the same 19-byte Display formatter
  at [0x24a7c50,0x24a7c63). Its CIE and FDE agree after placement.
  15/19 raw and all 15 fixed bytes agree. Its sole GOTPCREL at +15
  names Formatter::pad and selects 0x64df720 with RELATIVE addend
  0x167fa70. The pad implementation is untested here. Count the
  formatter once, separately from the 38 FDEs above.

## Reproduce

From repository root on Linux x86-64. [build.sh](build.sh) copies the
locked harness, applies the two field changes outside the checkout's
tracked sources and builds with rustc 1.95.0, ThinLTO, 16 units, v0
symbols, release overflow checks, save-temps and at most five jobs.
No executable is needed. The original cross-build linker override
also suppressed host quote build scripts here. A native final link
failed on unresolved jemalloc symbols. The commands below suppress
only the final binary link and inspect post-ThinLTO relocatable objects.
[offline.log](offline.log) includes tool versions, both clean runs,
the unmodified harness control and compiler-free replay.

~~~sh
p=research/work-items/RE-005-action-buffered-2097210
for d in work/buffered-one work/buffered-two; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/buffered.py" --objects "$d"
done
bash "$p/build.sh" work/buffered-original control
python3 -B "$p/buffered.py" --objects work/buffered-original --control
python3 -B "$p/buffered.py"
python3 -B "$p/buffered.py" --control
for d in work/text-one work/text-two; do
  bash "$p/build.sh" "$d" text
  python3 -B "$p/text.py" --objects "$d"
done
python3 -B "$p/text.py"
for d in work/cleanup-one work/cleanup-two; do
  bash "$p/build.sh" "$d" cleanup
  python3 -B "$p/cleanup.py" --objects "$d"
done
python3 -B "$p/cleanup.py"
python3 -B "$p/referents.py" --objects work/cleanup-one work/buffered-one
python3 -B "$p/referents.py" --objects work/cleanup-two work/buffered-two
python3 -B "$p/referents.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

The wrapper names are inferences. Original spelling, shared helper
placement, unselected calls, GOT contents, data/vtables, behavior
and whole-ELF identity remain open. Next bind the calls outside SELECT
to the compiled error constructors at the end of the field paths.

## Which errors and recursive drops do the four readers select?

Reference 9167f365fb, same artifact and builds above. The previous
selection stopped before several MessagePack errors and the second
Content drop. [errors.py](errors.py) extends the two graphs through
every PLT32 displacement whose node destination is in
[0x1400000,0x2624460). It resolves the compiler's section and symbol
independently at each such edge. A repeated target must select the
same definition and two targets cannot share a definition within a
build. The extra MessagePack variant constructor is a separate
control root. No caller in this sample reaches that root.

| Added comparison, ELF VA | Role from object | Raw | Fixed |
| --- | --- | ---: | ---: |
| 0x17fbab0..0x17fbb34 | unknown_field | 111/132 | 108/108 |
| 0x17fbba0..0x17fbc24 | unknown_variant control | 111/132 | 108/108 |
| 0x17fbb40..0x17fbb9d | invalid_length | 78/93 | 77/77 |
| 0x18be120..0x18be1ba | custom with fmt arguments | 138/154 | 138/138 |
| 0x230ce30..0x230cfed | Content drop | 385/445 | 385/385 |
| 0x22faae0..0x22fab1c | Content pair drop | 43/60 | 40/40 |

These six existing dependency windows give 866/1,016 raw bytes,
856/856 outside 40 relocation fields, zero raw-equal bodies and
six qualified FDEs. The two drop rows reproduce in both builds of
both modes. Count each VA once. There are five object hashes in
the table and the Content hash already occurs at 0x21d8eb0. All
six CIEs, FDEs and applicable LSDAs agree after placement. The
previous JSON 0x21def40 FDE padding difference persists.

### Constructor control

The dependency label for node115-rmp-json-w13-17fbab0 at the
reference revision names unknown_variant. The object's code hash
d2fbc9dd5d1f79e40e216aaf3a03ce16cb8c89075c1c91886247ba7c47cde86d
is shared by both constructors. Exactly three in-lane FDEs pass
that mask. The two rows above share the formatter at +33/+72,
OneOf slot at +94 and custom callee at +119. Only the format
operands at +45 and +106 separate them. The third candidate
0x14a1970 uses variant strings but different formatter and custom
addresses. It is excluded from the graph.

* The gas reader 0x20affa0 +548/+787 selects the field symbol in
  the object and 0x17fbab0 in the node. With zero expected fields
  the test of r8 at +17 falls through to the format at 0x444c91.
  Otherwise the branch leads to 0x443106. Both encode unknown field.
  The variant constructor uses 0x43fdff and 0x4365be. Swapping the
  compiled strings fails on both paths. This confirms the distinction
  used by [the assets comparison](../RE-004-i3908-assets-relocations/)
  and explains why the registered label cannot identify this caller.
* The same gas reader +1958/+2397 and priority +2812/+3093/+4565/+8411
  call 0x17fbb40. Its +70 selects the invalid length format at
  0x44a7ff. Its +80 reaches the same custom implementation as both
  constructors. The length formatter and OneOf addresses are recorded
  as references. Their implementations are outside this comparison.

### Cleanup and graph bounds

The four parents each call 0x21d8eb0 seven times. This definition
and 0x230ce30 have identical unlinked bytes and relocation masks.
Their +26 dispatch tables at 0x5e4b38 and 0x5ea39c agree with all 21
compiled entries relative to their own function starts. The last
entry is checked separately by flipping a bit. Each calls itself at
+189/+203. Both use 0x230ce30 at +110/+160/+175/+305/+398 and
0x22faae0 at +350. The pair drop calls 0x230ce30 at +8/+27/+42.
Swapping the definitions would break the shared destination at +110.
This also explains the separate cleanup targets in the
[tagged visitor](../RE-010-tagged-content-visitor-115/).

Including the control, MessagePack has 26 definitions, 156 in-lane
PLT32 sites, 39 outside and 121 GOTPCREL fields. JSON has 24, 122,
51 and 126 respectively. These are build observations with shared
sites across modes. A changed displacement survives masking but
fails destination equality. A changed first opcode fails the fixed
byte check. For external calls and GOT slots the record checks
consistent destinations per symbol and records the RELATIVE addend
where present. Eight memcpy references use GLOB_DAT at 0x64df508.
The 43 resume calls use PLT 0x63f0a50 and JUMP_SLOT 0x64ee178.
The checks establish references, leaving imported implementations,
other helper PC32 data, vtables and final linkage open. No registration,
gate or ownership change.

[errors.json](errors.json) stores the added rows and a graph delta
over decimal.json with text.json and cleanup.json substitutions.
[errors.log](errors.log) records both object comparisons and replay.
The second JSON build moved the local drop from section 76 to 81.
Section indices may move after checking the actual definition
relationships in each build. Reuse the two cleanup and two buffered
build directories from the commands above.

~~~sh
p=research/work-items/RE-005-action-buffered-2097210
readelf -rW artifacts/node/115/hl-node | grep -E 'memcpy@|_Unwind_Resume@'
python3 -B "$p/errors.py" --objects work/cleanup-one work/buffered-one
python3 -B "$p/errors.py" --objects work/cleanup-two work/buffered-two
python3 -B "$p/errors.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

Next test the helper PC32 tables, constants and visitor methods
against both object graphs.

## Does a buffered zero take the success path?

Same node #115 and builds, graph reference 01b153d8a6. The gas
auction readers use both an ordinary and a nonzero count. In the
MessagePack reader 0x20affa0 the fields at +947/+1087/+2055/+3106
reach 0x200c380. Its four inner calls lead to 0x1feff60. The JSON
reader 0x20f4fe0 +889/+995/+1613/+2384 reaches 0x200d2f0 and then
0x1ff0390. In contrast the count shared with the priority reader
uses 0x200d600 and 0x200cae0 respectively. Their four inner calls
each select the plain u64 reader. Offsets are displacement sites.
These are inferences from the compiler symbols, guards and vtables
together. Source field spelling remains open.

| Reader and ELF extent | Raw equal | Fixed equal | Success offset | Other tag offset |
| --- | ---: | ---: | ---: | ---: |
| MessagePack u64 0x1ff05c0..0x1ff0813 | 494/595 | 487/487 | 418 | 441 |
| JSON u64 0x1fefdf0..0x1feff52 | 297/354 | 294/294 | 227 | 251 |
| MessagePack nonzero 0x1feff60..0x1ff0385 | 884/1061 | 873/873 | 881 | 907 |
| JSON nonzero 0x1ff0390..0x1ff05bf | 470/559 | 467/467 | 432 | 456 |

[helpers.py](helpers.py) checks the unsigned range test after a
32-bit decrement of the zero-extended content tag. Only tags 1 to 8
index the tables. These are **buffered content tags**, unrelated to
the external MessagePack marker numbers. Each compiled table entry
matches the node load and branch path in [helpers.json](helpers.json).
For tags 1 through 4 the loads are unsigned with widths 1, 2, 4,
8 bytes at the corresponding offsets from the buffer. Tags 5 through
8 use the same widths with sign extension for widths below eight.
The plain path jumps to success for every unsigned load and accepts
signed values with a clear sign bit. The nonzero path uses JNE for
unsigned values and JG for signed ones. Both readers invert the
signed 32-bit branch to place success on the fallthrough path (JS
or JLE). This preserves the upper half of the u64 range on the
unsigned nonzero path.

Static controls evaluate each decoded branch at zero, one, minimum,
maximum and signed minus one where applicable. Tag zero underflows
the decrement and tag nine is immediately above the table. The
checks range over all 256 input tag bytes. The paths are static
observations. No target execution or guarantee about error formatting
on arbitrary input follows.

### Remaining helper PC32 operands

The two object runs start at the graph roots and use the current
build's unit and section numbers to find each helper. Verify each
section and placed frame before resolving its data. Every helper
PC32 field outside the prior parent, error and drop comparisons
is included. The 78 references comprise 37 vtables, 13 formatter
addresses, 14 byte strings, five source locations and nine tables
with 103 entries. The two modes share the 22-entry table for
0x21dee30, giving eight distinct tables and 81 distinct entry
sites. Every table rejects truncation and a changed last offset.
The two 24-byte location records again have path lengths 94 vs
61 but matching suffix and coordinates (1630:21 and 1575:21).
Only the suffix is retained.

* Plain counts select 0x642b058, whose method slot resolves to
  0x26a1720. Nonzero counts use two different vtables 0x6435a90
  and 0x642c138 with the same method 0x26a1d90. The four vtable
  references from the bool options agree at 0x64278a8. The string
  readers use 0x6427988 and 0x6436610 with method 0x26a1570.
  The five different object method names select five distinct node
  methods across the sample. All method bodies are outside this lane.
* At +3 the 0x25d57b0 helper loads the eleven bytes of Unvalidated
  at 0x5f174d. The MessagePack integer paths load invalid value
  at 0x446a6b. The invalid type helper uses 0x44f07a instead.
  Formatter 0x2d49fb0 is checked for extent only.

The complete sample including the constructor control now accounts
for 237 PC32, 368 PLT32 and 247 GOTPCREL fields over 50 build/VA
pairs. With shared VAs counted once this gives 234, 342 and 229
respectively over 44 FDEs. The four rows above are a subset of the
previous comparisons. No windows, ownership or gates change. Imported
bodies, relocations beyond the first referenced records, path prefixes,
the JSON padding difference and the full component remain open.

[helpers.log](helpers.log) records both compiled runs and replay
with Capstone 5.0.7 for x86-64. Reuse the same four directories
from the reproduction commands above.

~~~sh
p=research/work-items/RE-005-action-buffered-2097210
python3 -B "$p/helpers.py" --objects work/cleanup-one work/buffered-one
python3 -B "$p/helpers.py" --objects work/cleanup-two work/buffered-two
python3 -B "$p/helpers.py"
python3 -B "$p/referents.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

Next resolve the JSON MapDeserializer FDE padding through the input
object's unwind section ordering.

## Is the map-end FDE difference part of the unwind program?

[mapend.py](mapend.py) traces the JSON map-end helper at
0x21def40..0x21defde to the Content drop via +87 and +140. Its
158 bytes, nine relocation fields, CIE, personality reference and
LSDA reproduce across all the cases below. The code has 124 raw
equal and 122/122 fixed bytes. [mapend.json](mapend.json) retains
the unmodified object records with offsets relative to the input
.eh_frame section, its extent and alignment, and the node results.
The body and relocation arrays are the corresponding decimal.json
rows. The FDE size below includes the initial length word.

| JSON build | FDE offset | FDE bytes | Bytes following | Gas / priority section sizes |
| --- | ---: | ---: | ---: | --- |
| 16 units | 19220 | 60 | 0 | 2997 / 6712 |
| 8 units | 67368 | 56 | 248 | neither standalone symbol found |
| 24 units | 9604 | 60 | 0 | 2997 / 6712 |
| 12 units | 50460 | 56 | 3660 | 4182 / 5421 |
| 14 units | 50136 | 56 | 208 | 4382 / 5754 |
| 16 with two vote variants in Twins | 19220 | 60 | 0 | 2997 / 6712 |
| 16 without borrowed CreateVaultAction in Untagged | 20120 | 56 | 0 | 3233 / 7511 |
| 16 with Vec of u32 in Twins | 22400 | 56 | 0 | 2997 / 6712 |
| 16 with Vec of u16 in Twins | 22400 | 56 | 0 | 2997 / 6712 |
| 16 with Vec of u8 in Twins | 22652 | 60 | 0 | 2997 / 6712 |

All four 60-byte records in this first series end an eight-byte-aligned section at
an offset where a 56-byte final record would leave the section
four bytes short of alignment. The final records beginning at
20120 and 22400 need no such padding. The nonfinal record at
50460 also starts four bytes off alignment and stays 56 bytes.
This supports section-end padding as the explanation. The control
records retain the larger length and four zero bytes. No trimming
is used. Flipping byte 23 in the unwind program fails in every case.

The u32 and u16 builds retain the entire priority → map end →
Content drop chain. The priority field +3625 selects the local
map end definition. Both its drop calls select one local definition.
All three bodies qualify, 6,796/7,315 raw bytes and 6,755/6,755
fixed bytes. The three complete FDEs, CIEs and LSDAs agree after
placing their pointers. The u8 comparison retains the previous
map FDE mismatch. These extra vector consumers are experiments in
code generation. There is no inference of a W variant in the node.

**Negative result for the other caller.** All three vector builds
still select the helper via the gas reader's +1759, but the reader
has 2,673/2,997 raw and 2,647/2,697 fixed bytes equal. The 50
differences lie in +1665..+1718. The node selects rcx, rdx, rsi
in that order, testing stack +0x60, +0xc8 and +0xd0. The object
reverses the three instruction groups. The comparator checks each
group and retains the complete unmatched object. No build in this first series has both matching parent sections and the 56-byte map FDE.
This is a separate build result from the 16-unit graph above.
The 12 and 14 unit and reduced borrowed-enum controls record
the complete source lengths, hashes and call offsets only for
the unequal callers.

## Can both callers and the map FDE agree in the same build?

Yes. Both clean 24-unit JSON builds using map-inline reproduce the
complete gas and priority sections together with the 56-byte map
FDE. The only source change from the 24-unit control is an inline
attribute on the family B harness driver records::run. The driver
calls unrelated account and builder readers. This tests the effect
of object layout. It provides no evidence about the node's original
build flags or source attributes.

| Additional JSON build | Map FDE offset | FDE bytes | Following | Gas / priority |
| --- | ---: | ---: | ---: | --- |
| 16 with Vec of u32 or u16 in Untagged | 22436 | 60 | 0 | 50 gas differences / qualified |
| 16 with Vec of u8 in Untagged | 23876 | 60 | 0 | 50 gas differences / qualified |
| 16 omitting direct BackstopLiquidator or PriorityTracker use | 22268 | 60 | 0 | 50 gas differences / qualified |
| 16 omitting direct CloidTracker use | 19220 | 60 | 0 | both qualified |
| 20 | 12992 | 56 | 208 | extent misses 3233 / 7511 |
| 28 or 32 | 8772 | 60 | 0 | both qualified |
| 24 with records::run inlined | 9528 | 56 | 0 | both qualified |

Each omission above removes one both call in exch::run. The
borrowed-vector cases put W first in Untagged. Every 50-byte
miss has the same three reversed select groups as the Twins cases.
The 20-unit control selects the map at +1784 and +3610, like the
reduced borrowed enum. Its parent hashes are in mapend.json.

The unmodified 24-unit control puts the 1334-byte records::run in
the unit containing both callers and the map end. Its 76-byte FDE
starts at 3408. In the inline builds there is no standalone driver
in that unit. The two parent FDEs move from 7712 and 7796 to 7636
and 7720. The map FDE moves from 9604 to 9528. This accounts for
the four-byte change in final alignment. The strict comparator
rejects the control's 60-byte record and accepts both new records
without trimming. The body, unwind and LSDA tests keep the two
different drop definitions at 0x21d8eb0 and 0x230ce30 separate.

[complete.py](complete.py) retraces the local and external definitions
from the two JSON roots. For each build it checks code, relocation
fields, symbols, imports and call indices against decimal.json and
errors.json and places every current CIE and FDE independently.
[mapend.log](mapend.log) includes the raw object FDEs. Each line
after the extraction hashes gives VA, unit, section, length, raw
equal, fixed equal, FDE offset and record hex. The 24 definitions
cover **13,967/15,434 raw** and **13,870/13,870 fixed** bytes,
with 391 four-byte fields. This is a sum over distinct target VAs.
The shared drop code is included at each of its two actual sites.
There is no additional registry or unique-code credit.

* All 122 in-lane PLT32 calls select the same definitions. The
  51 remaining direct fields and 126 GOTPCREL fields retain the
  imports documented above. External body identity stays open.
* The 92 PC32 fields comprise two drop tables and 90 parent and
  helper references. Both 21-entry dispatch tables reproduce.
  The other records are re-extracted by section and checked against
  the target and the previous referents and helpers records.
  The same source-path length and formatter placement exceptions
  apply. Method bodies and the full linked data graph remain open.

Use the original decimal pair as buffered-one and buffered-two.
The u32 and inline variants each have two clean builds. The other
controls are reused on the second pass. From the repository root
with Bash and the pinned Rust compiler:

~~~sh
p=research/work-items/RE-005-action-buffered-2097210
controls=(8 24 12 14 extra less)
more=(u16 u8 borrow-u32 borrow-u16 borrow-u8 BackstopLiquidator PriorityTracker CloidTracker 20 28 32)
for n in "${controls[@]}" u32 "${more[@]}" inline; do
  bash "$p/build.sh" "work/map-$n" "map-$n"
done
for n in u32 inline; do
  bash "$p/build.sh" "work/map-$n-repeat" "map-$n"
done
python3 -B "$p/mapend.py" --objects work/buffered-one "${controls[@]/#/work\/map-}" work/map-u32 "${more[@]/#/work\/map-}" work/map-inline
python3 -B "$p/mapend.py" --objects work/buffered-two "${controls[@]/#/work\/map-}" work/map-u32-repeat "${more[@]/#/work\/map-}" work/map-inline-repeat
python3 -B "$p/mapend.py"
python3 -B "$p/complete.py" work/map-24 24 --padded-control
python3 -B "$p/complete.py" work/map-inline 24
python3 -B "$p/complete.py" work/map-inline-repeat 24
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

No gate change. Next check the in-lane core formatting and panic
targets reached through GOT slots against independent builds.

## How do buffered errors reach the string writer?

Reference b3cb0dcbab, same node #115 digest and ELF VA convention
as above. [imports.py](imports.py) takes the cleanup MessagePack
and inline JSON builds. It follows the readers' in-lane GOTPCREL
references into the post-ThinLTO core and alloc objects from each
build. These are Rust 1.95.0 dependencies. This adds caller and
unwind evidence to the existing [sysroot work](../RE-002-node115-rust-sysroot-identity/).
The figures below add no first-party or registry credit.

### Observations

The columns count references per build. MessagePack includes the
+15 field of the shared Display helper at 0x24a7c50 once. The
other 73 fields belong to the two graphs checked above. Repeated
callers across modes count in both columns.

| RELATIVE slot | Addend | Object symbol or role | MessagePack | JSON |
| --- | --- | --- | ---: | ---: |
| 0x64df498 | 0x141e264 | raw_vec::handle_error | 2 | 1 |
| 0x64df4c0 | 0x1680cab | panic_in_cleanup | 25 | 28 |
| 0x64df520 | 0x1681da0 | panic_const_add_overflow | 3 | 7 |
| 0x64df6c8 | 0x1689420 | usize Display | 1 | 0 |
| 0x64df6e8 | 0x141e3a0 | format_inner | 1 | 0 |
| 0x64df720 | 0x167fa70 | Formatter::pad | 1 | 0 |
| 0x64df770 | 0x1680bd0 | expect_failed | 2 | 2 |
| 0x64dfca8 | 0x16815e0 | from_utf8 | 0 | 1 |

* The gas and priority invalid_length paths through 0x17fbb40
  use two argument pairs at rsp+32. The first function pointer
  at rsp+40 comes from +36. The undefined symbol is the usize
  formatter although the 266-byte definition also exports a u64
  alias. The second at rsp+56 comes from +58 and names the
  Expected formatter at 0x2d49fb0. The unknown_field path at
  0x17fbab0 instead starts at rsp+16 with the string formatter
  at rsp+24 and adds OneOf at rsp+40 only on the nonempty branch.
  The three compiled descriptors have one or two 0xc0 markers.
* Both constructors pass an aligned argument pointer in rdx to
  0x18be120. The even branch reaches format_inner at +31. The
  odd branch shifts the tagged length and bypasses format_inner.
  The common return stores tag 6 at +125. In format_inner the
  template and argument pointer move to r15 and r14. At +269 the
  vtable goes into rsi. The +288 call reaches 0x1680500 with the
  template in rdx and argument pointer in rcx.
* In 0x1680500 the short literal path calls the method at
  [rsi+24] via [rbp-88] at +117. The 0xc0 path indexes a 16-byte
  pair, reads the pointer at +0 and calls the function at +8
  (instruction +358). The index advances on success. The
  [imports.log](imports.log) format rows show the resulting
  literal spans and stack slots for the three observed descriptors.
  This is a static interpretation of those paths conditional on
  successful writes. Arbitrary argument opcodes remain outside it.
* The 48-byte vtable at 0x63f3d50 binds String drop at 0x141c960
  and write_str, write_char and write_fmt at 0x141e8f0, 0x141e7e0
  and 0x141ed80 respectively. A one-slot shift selects a 263-byte
  body instead of 97 bytes. The write_fmt definition itself refers
  back to this vtable. The 32-byte error vtable at 0x63f3ca0
  selects 0x141e7c0. All five method or drop bodies compare.
* The format_inner call-site range [269,363) covers the writer
  call and the unwrap_failed call. Its landing pad at +376 tests
  the capacity, conditionally releases via +396, then resumes via
  +404. The adjacent ranges [0,269) and [363,408) have no pad.
  The other LSDA in the dependency set belongs to 0x1680d00,
  where [35,45) lands at +47 with action 1.
* The JSON string path 0x200df20 +128 selects the 503-byte
  from_utf8. The +46 PC32 operand there selects a 256-byte table
  at 0x46ebe7. All table bytes reproduce.

### Comparison and controls

Require the same caller bytes, fields, symbol imports and call
indices as the preceding experiment. Resolve each new root by exact
mangled name. For local references use the defining section and
value, including the unique function at a section-symbol address.
Follow text and vtable edges to a fixed point, requiring consistent
bindings of definitions and VAs. Check full target FDE ranges, all
fixed bytes, placed CIEs and FDEs, and both LSDAs. Displacement
offsets in the log are relative to each body start. The body lines
give mode, VA, crate, section, size, raw and fixed equality counts,
object-code and target hashes, raw object CIE, FDE, LSDA and aliases.

| Dependency sample | FDEs | Raw bytes equal | All fixed bytes equal |
| --- | ---: | ---: | ---: |
| MessagePack | 28 | 5,869 / 6,126 | 5,854 |
| JSON | 15 | 3,262 / 3,391 | 3,259 |
| Union by VA | 29 | 6,368 / 6,629 | 6,353 |

The 14 shared VAs agree on compiled bytes, fields and referents.
Three bodies are raw equal (0x1680500, 0x1686260, 0x1687260).
The other 26 qualify outside 69 four-byte fields with addend -4.
Of these, 31 select compared code (3 PC32, 6 PLT32, 22 GOTPCREL).
Another 28 PC32 fields select 19 constants, 4 complete Rust
locations, 3 vtable references and 2 four-entry dispatch tables.
The table offsets in Formatter::pad and pad_integral differ even
though they both use the same pair of 16-byte constants.

Every first-opcode flip fails comparison. Changing the final
dispatch byte fails the placed table check. A stronger control
swaps the Display reference in expect_failed +27 and unwrap_failed
+35 to 0x24a7c50. The masked callers and both 19-byte callees
still qualify, even with the same destination slot 0x64df720.
The actual displacements select 0x1687590 in both cases. Counting
the shims as independent evidence of different behavior would
therefore be unjustified.

The remaining 10 fields are external (nine GOTPCREL and one PLT32).
They reference allocator functions, memcpy, the Rust allocation
error handler, rust_begin_unwind and _Unwind_Resume. Their bodies
and the out-of-lane Expected and OneOf methods stay open. No gate
change. A next question is whether the same string-writer bindings
hold for independent in-lane error constructors outside these readers.

### Reproduce the dependency comparison

Linux x86-64, Python 3.12.3, GNU binutils 2.42 and the pinned
toolchain above. From the repository root, using two fresh output
pairs or the corresponding cleanup and inline builds above, keep
the post-ThinLTO core and alloc objects. Both pairs produced the
same complete log. No binary execution.

~~~sh
p=research/work-items/RE-005-action-buffered-2097210
for n in a b; do
  bash "$p/build.sh" "work/error-rmp-$n" cleanup
  bash "$p/build.sh" "work/error-json-$n" map-inline
  python3 -B "$p/imports.py" "work/error-rmp-$n" "work/error-json-$n" > "work/imports-$n.log"
  cmp "$p/imports.log" "work/imports-$n.log"
done
f=artifacts/node/115/hl-node
readelf -rW "$f" | grep -E 'memcpy@|_Unwind_Resume@'
objdump -Mintel -d --start-address=0x17fbab0 --stop-address=0x17fbb9d "$f"
objdump -Mintel -d --start-address=0x18be120 --stop-address=0x18be1ba "$f"
objdump -Mintel -d --start-address=0x141e3a0 --stop-address=0x141e538 "$f"
objdump -Mintel -d --start-address=0x1680500 --stop-address=0x16806c0 "$f"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~
