# RE-002 #3929 · Hyper reset and body event arguments

RR04 ELF integration, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference base `54f33012d9` plus the lane's [header table
comparison](../RE-002-i3929-elf-header-tables/README.md).
Static observations and dependency attribution only. No registry or gate change.

## Which value does each event format?

The [single-message scan](../RE-002-i3929-elf-tracing-events/README.md)
left these four FDE/site pairs unresolved. Three callers pass the same
RST_STREAM template at 0x44e3c5 to the tracing dispatcher 0x5d004c0.
Each follows a second poll_reset call with ECX set to 1. The site load
through GOT 0x64e05e0 reaches 0x64f35f8, whose metadata at 0x645e740
points back to it and names hyper-fork proto/h2/mod.rs line 151.
The other reset site 0x64f35e0 uses the same literal. Identifying the
site by the text alone would conflate two branches.

| Caller VA and size | Call VA | poll_reset | R14 definition | Reason at RSP+ | Value table | Dispatch VA |
| --- | --- | --- | --- | --- | --- | --- |
| 0x14e4320, 2309 | 0x14e43c7 | 0x14e8970 | 0x14e48ab | 8 | 0x63fa5a0 | 0x14e49b3 |
| 0x2a1bda0, 2309 | 0x2a1be47 | 0x248f460 | 0x2a1c32b | 8 | 0x6444078 | 0x2a1c433 |
| 0x175e530, 2324 | 0x175e5da | 0x170a8a0 | 0x175eaf0 | 0x10 | 0x640f3f0 | 0x175ebfc |

At 0x179637e in State::ensure_reason, a dword from RSI+RDX
goes to output+8 with dword 1 at +4 and tag 5 at +0. In each
poll_reset copy the call at +165 targets 0x17962a0. On that result
path the function reads the dword at RSP+0x10, writes it to R14+4
and sets the output tag to 5. The callers exclude 6, select 5 and
copy the dword from RSP+0x4c or +0x3c into the argument above.
The message pairs its address with 0x17a4a00 via GOT 0x64e0210.
The compiled Debug method indexes length and pointer tables at
0x499e80 and 0x6419fc0 below 14. This independently joins the
[known reason table](../RE-002-node115-h2-reason-debug-names/README.md)
to the three arguments. Index 0 selects NO_ERROR, 13 selects
HTTP_1_1_REQUIRED and 14 enters the fallback with Hex via 0x64e2528.
The alternate formatting path uses 0x64078f8.

The fourth pair is 0x175e530 with site 0x64f35c8 through GOT 0x64e05d0.
Metadata 0x645e6c8 names line 160. The indirect call at 0x175e5fb
through 0x64e0400 reaches Body::poll_data at 0x2e90400 with output
at RSP+0xf0. A 16-byte copy at 0x175e643 takes output+24 to RSP+0x28.
The first qword reaches RSP+0x118 and Display at 0x1689420 through
0x64df6c8. The switch at 0x175e660 joins the zero test of [R13+8],
RecvStream::is_end_stream at 0x1799030 or a cleared EAX. AL is
stored at RSP+15 and paired with bool Display at 0x16896b0 through
0x64e0418. The template at 0x442dae identifies these as chunk byte
count and EOS. The event uses the same Value table as the reset in
this FDE and reaches dispatch at 0x175e87e.

## Distinguishing shared compiler output

The [existing caller study](../RE-002-node115-whole-dep-vendored-crates-proof/README.md)
links two callers to 0x248f460. Here the shared poll_reset object
has a distinct RELRO binding for each of its three target extents.
The fourth row is the EOS helper. In each row the PoisonError vtable
has size 16 and alignment 8. The +0 drop relocation agrees with a
direct cleanup call in the same body. The +24 Debug method and the
other cleanup have independent complete FDE comparisons as well.

| FDE | PoisonError table | Drop | Debug | Other cleanup | streams.rs Location |
| --- | --- | --- | --- | --- | --- |
| 0x14e8970 | 0x63fb820 | 0x14efea0 | 0x15cb400 | 0x14f0c30 | 0x63fb260 |
| 0x248f460 | 0x64314b0 | 0x24ac400 | 0x2b47700 | 0x24b6dd0 | 0x6430c68 |
| 0x170a8a0 | 0x640ca48 | 0x1713ea0 | 0x173bd80 | 0x1714880 | 0x640c3a0 |
| 0x1799030 | 0x64185c0 | 0x179a5d0 | 0x17a2570 | 0x179b0e0 | 0x6417b88 |

The three reset Locations all select 1241:47. Their dangling-key
path selects store.rs 203:17 via 0x64145b0. The EOS helper selects
1310:40 and 192:17 via 0x6417b88 and 0x6414598. Matching drop code
does not fix a unique generic parameter. The evidence supports
h2 stream contexts without inferring the source type from the label
of a shared drop window.

## Comparison and controls

All addresses are ELF VAs. Subtract 0x1000 for .text file offsets,
0x2000 for GOT and RELRO, 0x3000 for .data and zero for .rodata.
[offline.log](offline.log) records 21 disjoint data records, 880
bytes with 54 dynamic pointer slots. The unplaced object bytes
match the file images, including zero-filled fields. Object absolute
relocations and target RELATIVE destinations are checked separately.
These totals include previously studied tables and sites. They count
each VA once within this replay and confer no incremental byte credit.

Body lines give start, FDE record, size, raw-equal and equal non-field
counts, both SHA-256 values, object, section and all decimal
offset/type/addend triples. Only four bytes per compiler relocation
of type 2, 4 or 9 are excluded. Each complete body is compared with
its unwind record using the sibling checker. Of 38 distinct target
FDEs with 27 distinct unlinked byte strings, two are raw equal and
36 agree only outside relocation fields. Raw equality is 9445/10244,
non-field equality 9400/9400. One-bit code mutations fail. Shifted
reason arguments fail in all three callers. Shifting literals by one
fails except for the single opening parenthesis at 0x46e7c4, adjacent
to another opening parenthesis. The PC32 operand distinguishes them.

The 2310-byte compiled PipeToSendStream::poll is unequal in extent
to all three callers. No placement or full caller match is claimed.
Switch rows preserve six four-entry tables at 0x464df8, 0x464e08,
0x6013a0, 0x6013b0, 0x480ddc and 0x480dec. The object has two
adjacent PC32 subtables referenced at +1750 and +293. Their labels
agree by first instruction with each target arm, allowing the body
pointer to be R13 instead of R12 in 0x175e530. A fifth cell in the
upper table leaves the decoded instruction set. This supports table
bounds without proving every runtime index.

Normal-edge reaching definitions assume balanced SysV calls, preserved
callee-saved registers and no fallthrough from expect_failed,
handle_alloc_error or panic_in_cleanup. All three helpers end in calls
without a RET. Including false fallthrough from the cold error blocks
produced spurious R14 definitions at 0x14e4337 and 0x14e46df.
The R15 definition at 0x175e5aa supplies RSP+0x38 at both events.
Event rows give site, construction start, dispatch, Value table, RSP
offsets of event, value set, entry, message and arguments, then bytes.
This is a structural witness assuming ordinary stack ownership across
calls. No exceptional path or general alias analysis was attempted.

Adding four pairs to the [prior 891](../RE-002-i3929-elf-event-keys/README.md)
gives 895/912. The remaining 17, exact caller builds, deeper helper
relocations, TLS access at 0x5c9f140, panic count, syscall, external
resume and whole ELF identity stay open. Next compare the shared
0x64f3478 and 0x64f34c0 paths starting at 0x14f7200.

## Replay

Use the [header packet](../RE-002-i3929-elf-header-tables/README.md)
for the exact two offline ThinLTO build pairs and locks on Linux
x86-64 with rustc and Cargo 1.95.0, Python 3.12.3 and Capstone 5.0.7.
The checker requires the sibling log to replay first. No captured
binary or built probe is executed. From the repository root run

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-pipe-reset
for d in A B; do
  python3 -B "$p/check.py" "work/thin12$d" "work/vend13$d" >"work/pipe14$d.log"
  cmp "$p/offline.log" "work/pipe14$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
