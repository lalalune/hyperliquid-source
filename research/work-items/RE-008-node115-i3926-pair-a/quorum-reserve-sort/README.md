# RE-008 #3926 · Wide quorum reserve and sort dispatch

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cc70fc898253f336a505e83ee3d71fabd29fd3d1. MIT replay.
Rust core and alloc keep their upstream licenses.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, GNU ar and rustc 1.95.0 (59807616e).

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
z=$p/quorum-reserve-sort
w=$(bash "$p/quorum-drain-archive/build.sh")
python3 "$z/check.py" "$w" > "$w/sort"
cmp "$w/sort" "$z/trace.log"
"$w/tests" --test-threads=1
```

The wide iterator replay first binds both voter calls and checks
the two vote builds, with six codegen units, PIE, checked overflow,
-O and LLVM import limit 80. Static comparison only. The two tests
exercise rebuilt quorum code. No node execution or new dependencies.

## Evidence and comparison

The previous result traced the Vec projection to its iterator.
Follow the same Vec symbol at +828 for reserve and the outer set
projection at +222 for insertion sort. The latter symbol shares
another specialization's section. Resolve by defined symbol index
and require zero start and full section size.

In original ELF VAs, the 0x22bdfa0 collector calls 0x231e050 at
0x22be2d5 and 0x26c8910 at 0x22be3ce. The vote archive supplies
130/142 and 234/238 raw bytes respectively. Both bodies agree fully
after S+A-P placement with no masks. The 44 and 80 byte FDEs and
shared CIE also match. trace.log records relocations, raw bytes,
frames, dynamic cells and 380 rejected single-byte mutations.
Two error calls share the 0x64df498 slot. The small sort uses
memcmp through GLOB_DAT at 0x64dfb50. The large sort uses the
RELATIVE slot at 0x64e4df8 pointing to 0x4f3cef0.

For nonempty inputs the decoded target r14 and source r15 tests
skip sorting for one key, take insertion sort through 20 and switch
at 21 using unsigned comparison. Both branches rejoin the builder.
The replay checks lengths 1, 2, 19, 20, 21, 22 and unsigned maximum
as branch operands only. Changing the threshold to 20 fails at 20.
The last branch trace is this deliberate mutation.

No new registration or gate. Existing dependency coverage includes
both functions. The new evidence binds their bodies and dispatch
to this specific quorum build. The projection itself remains split.
Large sort, error handler and imported memcmp bodies are outside
this comparison. The reserve call at 0x231e0af reaches 0x231dc90,
whose 233-byte FDE extent differs from the 359-byte finish_grow
in this archive. Next compare the allocation and reallocation
branches to explain that discrepancy.
