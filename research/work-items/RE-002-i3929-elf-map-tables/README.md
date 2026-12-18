# RE-002 #3929 · SmallMap JSON diagnostic tables in RELRO

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR04 ELF integration, foundation and its Serde dependencies. Reference
6f132aee70c317fb396c318dbba282d1b70fc8d3. All addresses are ELF VAs.

Can one locked build reproduce the reader, its Expected table, the
formatter, and the five Location operands together? The [earlier map
comparison](../RE-002-node115-elf-json-small-map/) checked table sizes
and required the locations to land in RELRO. The [object partition](../RE-002-node115-data-objects/objects.tsv.xz)
still lists 353 uncompared 32-byte tables with the zero-sized header
and a 25-byte method loading the map diagnostic. This is a historical
denominator. Other packets can overlap it.

## Evidence

There are 2,696 RIP-relative LEAs to those tables under the scan in
check.py. For 115 different tables the compiled reader matches an
entire caller FDE and a PC32 field at the observed LEA. Every one of
these readers passes its table to the same matching invalid_type body
at 0x5c54bd0 via the RELATIVE slot 0x64e0900. The other 238 tables
have no such witness in this build.

For example, the operand at 0x2d5f680 + 1474 in the 1,735-byte reader
selects 0x6437b58. The source relocation selects section 964 in object
2. Both tables have no drop pointer, size zero, alignment one and a
single relocation at +24. The source R_X86_64_64 with zero addend
selects the MapVisitor Expected method in section 899. The target
R_X86_64_RELATIVE addend is 0x2772ff0. Its 25 bytes match outside
PC32 +14, which leads to the same 29 bytes at 0x5f7437 as source
section 986. The formatter tail jumps via the writer's +24 slot.
The writer implementation is dynamic and remains open.

All 575 Location uses agree in file bytes, slot, path bytes, line and
column with serde_json 1.0.152. Each reader reaches 0x6453388 and
0x64533a0 twice (de.rs lines 1434 and 1445 at column 17) and
0x64528a0 once (read.rs line 570 at column 9). Switching to 1.0.154
preserves the entire unlinked reader section in all 115 comparisons
and both de.rs records, but gives read.rs line 597 in all 115. This
discriminates these builds, without uniquely dating the dependency.

The 118 distinct objects agree on 3,752 file bytes including 944 zero
slot bytes. The read.rs record already had credit. The 117 previously
uncompared rows comprise 3,728 bytes including 117 RELATIVE slots and
2,792 other bytes. Slot addends come from the target after checking
pointee content. This does not predict absolute link placement.
Repeated layouts and identical formatter bodies cannot identify the
key and value types or distinguish equivalent copies.

## Comparison and limits

All 116 code extents already have windows (115 in fp-foundation, one
in foundation-small-map-json-wave3). They support data comparisons
only. Across 204,627 bytes, 186,949 equal before relocation. All
186,023 outside 4,651 four-byte PC32, PLT32 or GOTPCREL fields agree.
Each mask must cover a decoded operand. The unwind comparator agrees
on 115 frames and reports padding at 0x2d68120. Of the reader edges,
1,557 have a helper match outside fields, 1,458 differ, 830 are
external sdallocx or _Unwind_Resume references and 115 point to switch
tables left to the earlier work. The other 690 are the tables and
locations above. No recursive helper closure, registry or gate change.

[Raw output](offline.log) lists objects O, extents F (start, end,
FDE, frame, source and target digests, raw equality, field count),
data D (VA, bytes, slot, addend, prior bytes), and table chains T
(table, reader, operand offset, method, literal, model, object/section
pairs for caller, table, method and text). R gives reader fields as
offset/kind/destination/status. G resolves GOT destinations. L gives
paths and N the failing control's reader, offset, source object/section
pairs and bytes. Matching uses the first complete witness in sorted
object order. The scan checks end-relative displacements against
linear Capstone decoding from FDE starts. It can miss indirect uses.
Truncating code or data, flipping an opcode or alignment/line bit,
omitting a slot and shifting an addend or literal by one all fail.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, NumPy
2.3.5, Capstone 5.0.7 and rustc 1.95.0 (59807616e). The script copies
the [Wave 3](../RE-001-node115-foundation-small-map-json-wave3/) layout
probe into fresh ignored directories. It selects the two in-tree
vendors in those copies, including the locked package version and
dev dependency. No Rust source edits. Both builds use the reference
drop model, release O3, 16 CGUs, checked overflow, ThinLTO, v0 symbols
and a remapped vendor prefix. The linker is disabled. The layout
stand-ins are compile-only. Neither probe nor capture is executed.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-map-tables
for d in map-a map-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" > "work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both clean replays were identical. Next isolate the 162 remaining
tables reaching 0x5941c70 through the MessagePack visitor defaults.
