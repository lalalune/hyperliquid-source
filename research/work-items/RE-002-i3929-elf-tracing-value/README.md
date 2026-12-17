# RE-002 #3929 · Hyper message vtables at 0x645a210 and 0x645bb78

RR04 ELF integration, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `e42acffec00f84cf00a0d05d4c11575b7747c082`.
Static evidence for two fork events and a repeated RELRO family.
No registry or gate changes.

## Observations

The [tracing paths](../RE-002-i3929-elf-tracing-paths/README.md)
study inferred two Hyper callers from their messages. Its single
codegen unit build missed both extents. Rebuilding the same source
through the locked [client harness](../RE-002-i3929-p01-hyper-fork-client/README.md)
with its ThinLTO profile gives the following complete FDE comparisons.

| Function VA | Role | Previous length | Target and new length | Raw equal | Equal outside fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 0x2e7d610 | get_host_port | 912 | 964 | 822 | 816 | 37 |
| 0x2e8c660 | Pending::fulfill | 402 | 430 | 355 | 354 | 19 |
| 0x5d00090 | fmt::Arguments as tracing_core::field::Value, record | — | 23 | 20 | 19 | 1 |
| 0x1688720 | fmt::Arguments as Debug, fmt | — | 23 | 19 | 19 | 1 |

All four match outside compiler relocations. The existing
[same-length census](../RE-002-i3929-harness-same-extent-census/README.md)
has a different, unmatched get_host_port candidate. Prior comparisons
exist for [fulfill](../RE-002-i3929-hyper-fork-tracing-log-census/README.md)
and the two method bodies. No cumulative code credit here.

In get_host_port, PC32 at +794 reaches 0x645a210. In fulfill,
PC32 at +262 reaches 0x645bb78. The two 32-byte tables have the
same raw bytes and one compiler R_X86_64_64 at +24 naming record.
The corresponding R_X86_64_RELATIVE addends are both 0x5d00090.
The method loads the visitor function from RCX+96 and tail-jumps
to it after passing 0x64c71f8 in RCX. That table has exactly the
same header and zero file storage for its method. Its +24 addend
is 0x1688720. The compiler names the Debug implementation there.
The final GOT slot 0x64df6f0 reaches 0x1680500, a candidate for
core::fmt::write, which is outside the comparison.

All 62 RELATIVE entries targeting 0x5d00090 have nonoverlapping
32-byte RELRO candidates with null drop, size 16, alignment 8,
and exactly the one dynamic slot. They account for 1,984 file bytes,
including 496 pointer bytes. The two caller-anchored tables are
included in those totals. The other 60, including the
[earlier upgrade table](../RE-002-i3929-elf-upgrade-io/README.md)
at 0x6457220, have the same data and destination. Their ownership
by individual macro expansions is inferred only at the family level.
The different method at 0x64c71f8 excludes it despite raw equality.

The caller PC32 fields at +901 and +378 reach panic Locations
0x645a1f8 and 0x645cd38. Each node line agrees with its event
metadata even though the equal filename strings have different
addresses. For http.rs the Location uses 0x448bd0 and the metadata
uses 0x620afb. For upgrade.rs the corresponding VAs are 0x445ef1
and 0x622650. Each compiled Location differs at byte +16. The
node has line 287 column 5 and line 217 column 9. The build gives
280 and 236 with the same columns. The two source-line discrepancies
survive ThinLTO. There is no source-line masking or adjustment.

## Caller cross-check

Using the sibling RIP-relative scan, every table has a decoded LEA
reference. The 1,098 references span exactly the same 407 FDEs as
the 1,109 registration paths with a message field. To test this the
checker reads each field list from node RELATIVE entries and lengths
for every caller/metadata pair in the sibling report. The final rows
retain the count differences by function. Eleven FDEs each have
one more registration path than table load. Each has one LEA reached
from two distinct message callsites. For example 0x179d900 uses
0x64f1708 and 0x64f1720 with paths converging on 0x179daa4,
which loads table 0x6418a60.

The join rows give the FDE, LEA, table and callsite VAs, then path
offsets in hex from the FDE and any intervening call VAs. Search
forward from MOV references to a callsite or its GOT slot for fewer
than 80 instructions, stopping at a new such reference or table LEA.
Follow direct branches, assume calls return and exclude indirect jump
edges. This supports code sharing as an explanation for the difference.
It does not prove runtime feasibility or that a value is live across
a call. The scan covers final RIP disp32 fields decoded linearly from
FDE starts. Other ways to load a table can fall outside this search.

## Replay

Linux x86-64, Cargo and rustc 1.95.0, Python 3.12.3, pyelftools 0.33,
NumPy 2.3.5 and Capstone 5.0.7.
Use two fresh copies of the sibling's locked patched Hyper 0.14.16
source and the same harness. Omit the first build if those directories
already exist. Save intermediate objects with the crate's release
profile, ThinLTO, overflow checks and four jobs. The probe and the captured executable are never run.

```sh
p=research/work-items/RE-002-i3929-elf-tracing-value
s=research/work-items/RE-002-i3929-elf-tracing-paths
for d in A B; do
    bash "$s/build.sh" "fork8$d"
    bash "$p/build.sh" "fork8$d" "thin8$d"
    python3 -B "$p/check.py" "work/thin8$d" >"work/values8$d.log"
    cmp "$p/offline.log" "work/values8$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [two-build report](offline.log) retains raw code and every field
offset, kind, addend, calculated symbol base, GOT destination where
applicable and compiler symbol. Subtract 0x1000 for code file offsets,
0x2000 for RELRO and GOT, 0x3000 for data. Read-only literals have
identical VAs and offsets. The mask is four bytes per PC32, PLT32 or
GOTPCREL relocation. Derive the referenced base from field VA plus
signed displacement minus compiler addend only after preserving
the raw bodies. No target operand is used to build the candidate.
Checks reject a changed opcode and one-byte truncation per body,
shifted tables and substitution of the Debug table. Both fresh
build directories gave identical reports.

The other callers, full helper identities, unwinding, precise fork
edits, link placement and runtime behavior remain open. Next follow
the visitor's +96 implementation and check the value operands at the joins.
