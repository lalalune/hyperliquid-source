# RE-002 #3929 · Message keys behind h2 and Hyper switches

RR04 ELF integration, Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `6216655ce6` with the sibling
[header tables](../RE-002-i3929-elf-header-tables/README.md) comparison.
Static data and caller evidence for five pairs left open by the
[tracing event analysis](../RE-002-i3929-elf-tracing-events/README.md).
No registry or gate changes.

## Observations

All addresses are ELF VAs, with file offsets as in the header packet.
The executable reads signed dwords from four RIP-relative tables, adds
the table base and jumps through the resulting register. The log preserves
the indexing code, 84 table bytes and 21 destinations including repeats.

| FDE | Table VA | Entries | Jump | Boundary evidence |
| --- | --- | ---: | --- | --- |
| 0x151d0f0 | 0x466048 | 9 | 0x151e583 | Next base at +36, extra target 0x15208f8 inside an instruction |
| 0x151d0f0 | 0x46606c | 4 | 0x152091a | Next target outside FDE, bpl compared to 4, compiled result switch has four cells |
| 0x173be30 | 0x47f28c | 4 | 0x173bfae | Next base at +16, compiled client uses two references 16 bytes apart |
| 0x173be30 | 0x47f29c | 4 | 0x173c17d | Next target outside FDE, compiled last four cells share first two destinations |

The first Hyper table's apparent fifth arm would be a valid instruction
at 0x173c16f. Instruction boundaries alone would overstate its size.
Compiled PC32 fields +356 and +817 select offsets 0 and 16 in the same
32-byte table section. Labels use each subtable's own base. The object
supports the split and duplicate arm pattern. Caller extents differ, so
there is no raw table reproduction claim.

After pruning blocks unreachable from entry along normal edges, a reverse
walk from 0x1520ef9 finds 13 RBX definitions. From 0x173c261 it finds one.
All are LEA of RSP+0x120. The checker rejects intervening stack changes
and checks writes including all RBX aliases, assuming SysV callee-saved
registers and balanced calls. Representative paths use the low byte of
the word 0x101 stored at 0x15206ed (arm 1), and a possible input index
3 carried from RAX through RCX to the second Hyper table. Edges are
structural. No execution, feasibility of every condition, exhaustive
runtime index bounds or exceptional control-flow claim.

| Site | GOT | Metadata | Literal | Value vtable | Dispatch |
| --- | --- | --- | --- | --- | --- |
| 0x64f1c30 | 0x64e0cf8 | 0x641ad50 | 0x466370, 25 bytes | 0x63fc9c0 | 0x1520fd4 |
| 0x64f3988 | 0x64e16e8 | 0x645fa00 | 0x47f3ea, 51 bytes | 0x640de08 | 0x173c32e |
| 0x64f3058 | 0x64e03b0 | 0x645bf58 | 0x443c1c, 31 bytes | three below | FDE +1087 |

The symbolic stack walk connects each single message field to its entry,
value set and dispatcher argument, checking metadata back-pointers,
vtable method 0x5d00090 and direct call 0x5d004c0. Shifted keys and
shifted literals fail. For the first two the encoded second word equals
twice the byte count plus one. The patched client build supplies the same
site, metadata, table and message through the respective compiled
handle_poll2_result and ClientTask relocations. Their sizes are
2,693 vs 21,549 and 4,959 vs 5,484. These support inlining and dependency
attribution, with complete caller comparisons still open.

## The three read errors

At 0x14dc5d0, 0x172aad0 and 0x2aff2e0 the object paths converge on a
shared poll_read_body callsite via R12. The three vtables at 0x63fa5a0,
0x640d770 and 0x6445cb0 select the same method. The argument at RSP+0xa0
pairs RSP+0x78 with GOT 0x64df4b0, resolved to std::io::Error Display
at 0x5ca84b0. Its compiled FDE matches 556/631 raw bytes and all 539
outside 23 four-byte fields. Unwind comparison passes. This is a caller
binding to an existing standard library helper, no new byte credit.

The 2,009-byte comparator for 0x172aad0 misses one non-field byte at
0x172b276. The source loads RDI with MOV and the node uses LEA before
the cleanup call to 0x17263b0. No mask covers that change. The other
two callers span 2,006 bytes. See also the separate
[near comparison](../RE-002-i3929-p01-hyper-fork-near/README.md) for
0x14dc5d0. Counting each new FDE/site pair once extends the previous
886/912 witnesses to 891/912. The 21 others and deeper helper closure
remain open. Next inspect the 0x175e530 path for 0x64f35c8.

## Replay

Follow the sibling header packet for both pinned offline ThinLTO build
pairs and tool versions. From the repository root run the following.
No captured executable or built probe runs.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-event-keys
for d in A B; do
  python3 -B "$p/check.py" "work/thin12$d" "work/vend13$d" >"work/keys13$d.log"
  cmp "$p/offline.log" "work/keys13$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The checker first requires an identical header log. In [offline.log](offline.log)
defs rows give walk start, visited count, definition count and addresses.
Event and error rows end with RSP offsets of event, set, entry, key,
message and optional argument followed for errors by the raw path.
Compiled rows list object fields for site, literal, table and dispatch,
then site, metadata, vtable and literal sections and literal offset.
The miss row records both instructions and the complete offset/type mask.
