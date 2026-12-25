# RE-009 #3910 · Family bulk builder, panic data and iterator release

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b151da735841546a993c146e9bc339f6c7953371.

## Reproduce

Repository root with work/index, Python 3.12.3, binutils 2.42, Capstone
5.0.7, pyelftools 0.33, rustc 1.95.0 on x86-64 Linux. Use the same
independent pair-collector split rlib and staticlib build with overflow
checks, -O, 64 codegen units and ThinLTO. No Cargo changes.

~~~sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget
for p in pair-collector bulk-builder-data; do
  python3 "$d/$p/replay.py" | diff - "$d/$p/offline.log"
done
~~~

## Evidence

Change types: non-ui

Proof of change: bulk-ownership placed an existing census body and
reported a fresh 2184 versus 2168 extent mismatch. Follow the actual
bulk_push reference from pair-collector's rebuilt outer symbol. The
target call at ELF VA 0x5c40ac9 enters 0x5c3f1b0. Its normal and
exceptional calls at 0x5c3f6ac and 0x5c3fa19 both reference the same
local section in the new build. This is DedupSortedIter drop glue,
which reproduces the 172 bytes previously modeled with Peekable.
The name describes the rebuilt specialization. Original type names
cannot be recovered from byte equality alone.

Runtime logs: offline.log contains complete target FDE disassembly,
source bytes, symbols and placements. Each signed 32-bit field uses the
observed destination minus field VA minus four. No masks. Subtract 0x1000
for text file offsets, 0x2000 for location records and zero for strings
and the exception table. The three assertion messages match at 0x9443c6,
0x9443df and 0x4585c0. The four node.rs records are independently
compared including the zero on-disk pointer and its RELATIVE binding to
the same 91 bytes at 0x4344f8. The object string terminator is excluded
by the recorded length. Locations in use order follow.

| VA | Line | Column | Use |
| --- | ---: | ---: | --- |
| 0x64c0e40 | 367 | 9 | len > 0 |
| 0x64c0e88 | 1538 | 13 | old_left_len >= count |
| 0x64c0e58 | 698 | 9 | idx < CAPACITY |
| 0x64c0e70 | 240 | 77 | unwrap failure |

## Implementation and comparison

Test results: Two identical offline builds. Builder 2069/2168 raw,
cleanup 157/172 raw, together 2226/2340 raw and 2340/2340 placed.
All 37 text relocations accounted for. Rejected 41 code mutations
plus substitution of a different valid panic location. Data matches
96 message bytes, 96 location bytes, 91 shared path bytes and 52
exception bytes at 0x3fda98. Each byte flip rejected, counting the
shared path only once gives 335 distinct bytes.

## Results and limitations

These are dependency comparisons. Existing text coverage overlaps,
so no new text registration or gate requested. The controller can
check the four location bindings and exception table against existing
data coverage before any registration. Placement relies on the observed
layout. Native allocator and handle destruction implementations, imported
libc implementations, PLT and remaining unwind metadata are outside
this static check. No captured execution. Next compare the large-input
sort at 0x5c41320 and its scratch release in this same build.
