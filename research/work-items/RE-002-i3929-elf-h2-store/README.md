# RE-002 #3929 · h2 store pointers and tracing events

RR04 ELF integration for Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `03004da3029348308051b6b9d80c9e5791773f84`.
Static comparison of h2 0.3.26, core formatting and tracing data.
No new registry credit, prior evidence changes or gate request.

## Separating the two lookups

Both 106-byte FDEs match **both** compiled store lookups at all 90 bytes
outside the four displacement fields. The registry labels both Deref
(node115-conc-w17-178ecb0 and node115-conc-w17-178ee50). Equal code
cannot establish that label. Two independent observations distinguish
the second as DerefMut.

| GOT | RELATIVE addend | Compiled symbol | PC32 +91 Location | store.rs line, column | Aligned calls / ff15 calls |
| --- | --- | --- | --- | --- | --- |
| 0x64e0700 | 0x178ecb0 | Ptr::deref | 0x6414598 | 192, 17 | 13 / 20 |
| 0x64e0738 | 0x178ee50 | Ptr::deref_mut | 0x64145b0 | 203, 17 | 11 / 15 |

* After mapping the cached crate prefix to the observed vendor path,
  both 24-byte Location objects and their shared 67-byte filename
  at 0x445743 match raw. Previously the path length was 100. In h2
  src/proto/streams/store.rs these are the Index and IndexMut panics.
  Swapping Locations fails. Both helpers reference the same template
  at 0x43482c (+84), StreamId formatter at 0x178e3c0 (+72), and
  panic_fmt via 0x64df6b8 (+102).
* All six compiled caller shapes with a complete match use the expected
  named GOTPCREL operand at the exact offset. The checker scans .text
  for ff15 disp32 ending at either slot, verifies instruction boundaries
  from the containing FDE start, then compares against all client object
  functions referring to the two symbols. Nine target FDEs supply 24
  calls. Eleven more have a decoded slot but no full caller match here.
  This scan excludes register-indirect, tail and inlined uses.

The helper reads a pointer and two dwords at RDI+0, +8 and +12. It checks
the index against length at +16, uses the base at +8 and stride 0x130,
rejects tag 2 and checks the dword at +0x114 against the second key word.
The normal return in RAX is the entry address. The three failures share
one panic block. The offsets and tests agree with the compiled slab lookup.

## Following the returned pointer

The [earlier dispatcher study](../RE-002-i3929-elf-tracing-events/)
stopped when a call intervened. Of the 20 deref calls, 19 have paths
through the returned field address to a message at 0x5d004c0. The
remaining call at 0x1784864 is excluded from the event analysis.
At 0x177f1f0 (recv_headers), all three error paths have a complete
caller comparison and independent metadata cycles.

| Lookup instruction | Callsite | Metadata | Template | Dispatch |
| --- | --- | --- | --- | --- |
| 0x177f43e | 0x64f0838 | 0x6411fc0 | 0x440200 | 0x177f504 |
| 0x177fa26 | 0x64f0820 | 0x6412128 | 0x43ef9a | 0x177fada |
| 0x177fb81 | 0x64f0868 | 0x6412038 | 0x443ef4 | 0x177fc35 |

[events.py](events.py) tracks qword moves, vector copies, LEAs and
adds from metadata setup to dispatch on the nonempty field path. It
preserves SysV nonvolatile bases across the lookup and replaces RAX
with a distinct symbolic entry. Preloaded R12/R15 bases have a direct
predecessor witness of at most 192 instructions. This assumes normal
return, unchanged caller locals and no indirect edge along that prefix.
At dispatch it checks RDI, metadata, the single message field and index,
ValueSet, the 32-byte Value table pointing to 0x5d00090, template and
first formatter pair. Shifting the returned address by eight fails all
19 checks. This does not establish runtime path feasibility.

* Sixteen paths format +0x114 as StreamId. Three paths at callsite
  0x64f1588 use +0x124 and bool Debug, consistent with is_pending_open
  in streams.rs line 947. Two recv_data templates also carry a second
  formatter at 0x177ecc0. Its input value is outside this claim.
* Twelve paths have exact compiled operand offsets in full caller
  matches. Nine include raw 24-byte callsite and 120-byte metadata
  comparisons, matching relocation positions and a return edge at
  metadata +64. This checks cycle identity without resolving every
  string and vtable operand. Five distinct message tables match.
* Seven paths at 0x64f15d0 and 0x64f1630 have only separate executable
  PC32 witnesses to 0x445814 and 0x43053a. Across all 12 templates
  the union is 806 raw-equal bytes through the zero terminators.
  These 19 pairs in eleven FDEs are disjoint from the [five Body
  pairs](../RE-002-i3929-elf-body-unwind/). Combined coverage is
  885 of the 912 single-message pairs, with 27 open.

## Formatter and unwind comparisons

Of 24 complete 293-byte FDEs matching the compiled StreamId shape,
23 point at StreamId at 0x459bb0. The other, 0x3713980, points at
Discount at 0x459050 and is excluded. Both calls at +110 and +223
reach the same 419-byte Debug helper per accepted body, with six
distinct matching helpers overall. The five literal operands and the
+203 reference to 0x64078f8 agree across all 23. The 48-byte PadAdapter
table matches raw, including size 24, alignment 8 and three zero slots.
The compiler R_X86_64_64 references correspond to RELATIVE addends
0x1686bd0, 0x1686b70 and 0x168aa10 for write_str, write_char and
write_fmt. All three method bodies match outside fields. The last
uses PC32 +9 back to the same table and GOTPCREL +15 to 0x64df6f0.

[offline.log](offline.log) counts each target once. All 48 FDEs match
outside four-byte compiler fields, none raw, with 15 distinct unlinked
body hashes. Of 30,955 bytes, 27,818 agree raw and 27,643 of 27,643
agree outside fields. No operand placement. Controls reject a changed
first code byte, truncation and a changed first literal byte. Unwind
comparison via tools/unwind_compare_115.py checks extent, CFA program,
CIE with personality displacement blanked, personality name, LSDA and
types. The LSDA address is compared via its table. Seven LSDAs with
no type fields match 687 raw bytes. Other helper operands, full caller
coverage, linked layout and whole ELF identity remain open.

Addresses are ELF VAs. For code subtract 0x1000, for RELRO and GOT
0x2000, and for mutable data 0x3000 to get file offsets. Literal VAs
equal file offsets. Body rows give length, raw equal, unmasked equal,
object body hash, object, section and decimal field offset/kind/addend.
Frame rows give FDE record, LSDA VA, length and bytes. Event rows give
FDE, lookup, callsite, metadata, table, template, field offset, formatter,
start, dispatch, then RSP offsets of event, set, entry, key, message and
arguments. Path rows give hex predecessor offsets and contiguous bytes
from start through dispatch. Fields are hex offset to destination.

## Replay

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7.
Run from the repository root with the locked client dependencies cached.
The existing patched Hyper harness pins the MIT h2 release. Lock SHA-256
`46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3`.
Both runs reused prepared fork directories. ThinLTO release with overflow
checks and saved objects, four jobs sequentially. Neither probe nor node
was executed. A and B gave identical output.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-h2-store
for d in A B; do
  bash research/work-items/RE-002-i3929-elf-tracing-paths/build.sh "fork12$d"
  bash "$p/build.sh" "fork12$d" "thin12$d"
  python3 -B "$p/check.py" "work/thin12$d" >"work/store12$d.log"
  cmp "$p/offline.log" "work/store12$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next test the seven unmatched callers against the server monomorphizations
and distinguish the 0x17a1950 path for 0x64f18b8.
