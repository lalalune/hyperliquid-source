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
