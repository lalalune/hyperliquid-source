# RE-002 #3929 · Hyper Body replacement and unwind data

RR04, ELF integration, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `52a6d35059bc4c66d5853b5278283b60264b7d51`. Static parsing only.
The [existing cleanup placement](../RE-002-node115-hashbrown-hyper-body-link/)
covers the code and switch references using Hyper 0.14.29. Here the patched
0.14.16 client independently reproduces the same cleanup shape. The new
claims concern the unwind bytes, exception tables and the producers and
consumers of the [first two switches](../RE-002-i3929-elf-body-switches/).
No additional code windows, ownership changes or gate credit.

## Observations

A scan over all target FDEs with length 694 finds 20 matches to one
compiled Body drop section outside its 23 four-byte relocation fields.
The unlinked text agrees at 12,183 of 13,880 bytes. Only the fields at
the offsets printed in [offline.log](offline.log) are excluded from the
second comparison, which gives 12,040 of 12,040. Independently scanning
aligned .rodata words for the four compiled label offsets gives one
16-byte table per match. The PC32 base LEA in each body selects that same
table. The four destination offsets are 30, 177, 63 and 102. This repeats
the previous switch evidence as a control.

* The .eh_frame_hdr index, FDE start and complete range agree at every
  match. Each compiled 68-byte FDE reproduces the corresponding record
  after encoding the CIE distance, initial PC and exception table PC at
  +4, +8 and +17. All 1,360 resulting bytes agree, including padding.
  Placement uses the parsed target addresses. The CIE at 0x103d604 is
  shared and counted once. Its personality field resolves via slot
  0x64efa28 to the repository's rust_eh_personality at 0x5cad7b0.
  The CIE comparison zeros just the four personality displacement bytes
  and checks the name separately.
* There are 20 disjoint .gcc_except_table regions. Each agrees with the
  unmodified 120-byte object section, including the three alignment bytes
  after the 117-byte decoded LSDA. This accounts for 2,340 parsed bytes
  and 60 padding bytes. No type-pointer masks are needed. Each of the
  19 ranges per table starts and ends on an instruction boundary or the
  extent end. Every nonzero landing pad starts an instruction. Action 1
  leads to filter -1. The log gives all ranges, pads and covered calls
  as offsets from each FDE start. The repeated 380 ranges represent one
  compiled arrangement.
* The original client with futures-core and futures-channel 0.3.34 also
  reproduces the unwind records. It fails the code test in all 20 cases
  at +244 through +249. The 0.3.31 pair emits a locked bit clear there
  instead of the zero and exchange sequence. The only changes to the
  input lock are those two versions and checksums. This narrows the
  AtomicWaker observation without identifying a unique dependency graph.

## Caller and data evidence

The table coordinates and code addresses below are ELF VAs. Source, local
and saved are offsets from RSP in hex. The log includes raw instructions,
all cleanup FDE and LSDA addresses, raw FDEs and one shared LSDA image.
Code file offsets are VA minus 0x1000. The read-only data offsets equal VA.

| Caller | Tables | Source | Local | Saved | Replacement call | Drop | LSDA |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0x14ddb10 | 0x464da4, 0x464db4 | 668 | f0 | 1e0 | 0x14de6a1 | 0x14d5090 | 0x17383c |
| 0x16d05d0 | 0x47ccb8, 0x47ccc8 | 518 | 210 | f0 | 0x16d1057 | 0x16ce360 | 0x191cc8 |
| 0x2b05410 | 0x60440c, 0x60441c | 648 | f0 | 1e0 | 0x2b079e2 | 0x2ab0bd0 | 0x259e98 |

All three callers and the two compiled poll_catch sections of 8,248 and
8,264 bytes first copy 216 bytes via memcpy (target GLOB_DAT 0x64df508).
The next 48 bytes are transferred by three vector loads and stores. Both
indexed jumps load the first qword of that local copy. The old destination
is reached through a pointer at +0x1e8. A low dword equal to 4 skips
cleanup. Otherwise RDI carries that pointer into Body drop. The saved
48 bytes are then written over the destination. Both object calls
relocate to the compared drop section (section index 0x5e in the log).

The following mapping is an inference from the checked operands, branches
and the licensed fork's src/body/body.rs and src/proto/h1/dispatch.rs.

| Tag | First switch | Second switch |
| --- | --- | --- |
| 0, Once | Takes and clears +8 | Tests +8 and reads +24 when present |
| 1, Chan | Tests +8 for zero | Uses length at +8 |
| 2, H2 | Passes +24 to the end-of-stream check | Uses length at +16 |
| 3, Wrapped candidate | Skips length test | Same destination |

The shared unsigned comparison against -3 skips the flag clear for
0xfffffffffffffffe and 0xffffffffffffffff. This fits the two reserved
DecodedLength values. The second switch follows the false H2 result.
The other entries in that table are structural observations only. The
checks do not prove runtime reachability for all tag pairs. The old
value 4 is consistent with an empty option. The exact caller types,
complete unequal caller extents, allocator and other callee bodies,
and final linker layout remain open.

## Five dispatcher arguments

[events.py](events.py) follows the third switch in each caller through
all four tags to the call of 0x5d004c0. The event pointer in RDI selects
a ValueSet with one field. Its key carries the field-name slice,
callsite pair and index zero. The value points to the format arguments
and a table with words 0, 16, 8 and 0x5d00090. The argument for the
57-byte template at 0x4457a2 pairs a byte address with the formatter
at 0x16896b0 via 0x64e0418. Tags 0 and 1 supply a +8 zero test. Tag 2
passes +24 to 0x1799030, retains the result in AL and reloads metadata
after the call. Tag 3 supplies zero. The two static paths use the 22
bytes at 0x60643e with the tagged length 45. Both compiled sections
have matching literal bytes at PC32 references and a GOTPCREL reference
to bool Display. The latter supports the role of the node formatter.

| GOT | Callsite | Metadata | Dispatch call sites |
| --- | --- | --- | --- |
| 0x64e0408 | 0x64f36a0 | 0x645ec98 | 0x14de89c, 0x16d1235, 0x2b07d3a |
| 0x64e0410 | 0x64f36b8 | 0x645eba8 | 0x2b07c6c |
| 0x64e0420 | 0x64f3688 | 0x645ec20 | 0x2b07e4b |

For the last caller the checker adds all four computed jumps to the
normal control-flow graph. It excludes disconnected padding and walks
back from each metadata setup until an RBX write. All 11 definitions
are LEA of RSP+0x340. No intervening stack adjustment occurs, assuming
SysV callee preservation and normal returns. All six uses in this
caller reject an eight-byte shift of that base. [events.log](events.log)
records the definitions, event rows and instruction bytes in path order.
The five pairs were open in the [prior 912-pair study](../RE-002-i3929-elf-tracing-events/).
Together these observations cover 866 distinct pairs. The 14 paths
include repeated destinations and give no additional function credit.
Exception edges and runtime feasibility of logging remain untested.
Next distinguish the three unresolved 0x177f1f0 event paths.

## Replay

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. Use the existing locked client harness and its cached
registry sources including both futures versions. From the checkout root
use empty output directories. Builds use four jobs sequentially, release
ThinLTO, overflow checks, saved objects and remapped fork paths. No
compiled executable is run.

```sh
set -eu
r=research/work-items/RE-002-i3929-elf-tracing
p=research/work-items/RE-002-i3929-elf-body-unwind
for d in A B; do
    bash "$r-paths/build.sh" "base11$d"
    bash "$r-value/build.sh" "base11$d" "alt11$d"
    bash "$p/build.sh" "base11$d" "src11$d" "thin11$d"
    python3 -B "$p/check.py" "work/src11$d" "work/thin11$d" "work/alt11$d" >"work/drop11$d.log"
    cmp "$p/offline.log" "work/drop11$d.log"
    python3 -B "$p/events.py" "work/thin11$d" >"work/events11$d.log"
    cmp "$p/events.log" "work/events11$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two runs reused the earlier A and B alternate builds. Both reports
agreed byte for byte. The checker rejects a shortened body, a missing
personality, a changed LSDA range byte and one low-bit change at every
FDE byte. Moving the first arm forward one byte fails the boundary test.
