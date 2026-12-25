# RE-009 #3910 · Column-family sort frame lookup and recovery

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 0e326903e7382c14faed3c23ac8574a21d969ba0.
Static Rust dependency comparison only.

## Reproduce

Run from the root with the #115 FDE index, Python 3.12.3, pyelftools
0.33, Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0.

~~~sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget
for p in sort-scratch family-quicksort sort-frames sort-frames; do
  python3 "$d/$p/replay.py" | diff - "$d/$p/offline.log"
done
~~~

Replay requires the exact family-quicksort log including input hashes,
text, relocations and two Rust builds. Its pair-collector source uses
-O, overflow checks, embedded bitcode and ThinLTO. No new dependencies.
Use the two-unit quicksort and the 64-unit objects for the other five.

## Evidence

Change types: non-ui

Proof of change: Earlier comparisons stopped at the exception tables.
This checks how the unwinder reaches them and restores saved registers.
Runtime logs: offline.log retains object records, placements, original
bytes and rejected mutations. ELF VAs equal file offsets for these tables.

| Function VA | Header index | FDE VA | Object / target bytes |
| --- | ---: | --- | ---: |
| 0x5c3fd30 | 121172 | 0x13ca384 | 88 / 88 |
| 0x5c3fa30 | 121170 | 0xfdd6f8 | 76 / 76 |
| 0x5c411d0 | 121180 | 0xfdd8d4 | 80 / 76 |
| 0x5c41840 | 121189 | 0xfdda38 | 80 / 80 |
| 0x5c3fc00 | 121171 | 0xfdd744 | 84 / 84 |
| 0x5c41320 | 121181 | 0x13ca4c0 | 88 / 92 |

## Implementation and comparison

Header pairs are signed offsets from 0xb9ea40. Follow actual object
PC32 references to the text and LSDA sections, set the backward CIE
distance and place relative fields at their field VAs with zero addend.
The pivot loses four trailing DW_CFA_nop bytes and scratch entry gains
four, with corresponding length changes. This is an explicit layout
hypothesis. No instruction masks. Both zPLR records use CIE 0x103d604
with indirect personality slot 0x64efa28 resolving to 0x5cad7b0, and
point to 0x3fdacc and 0x3fdb30 respectively. The other four use zR
at 0xca6ed8. The quicksort's 0x0ed001 encodes a 208-byte CFA offset
after stack allocation. The same record restores that offset on the
exception path following the normal epilogue.

## Results and limitations

Test results: Two builds agree on 496 placed FDE bytes, 56 shared CIE
bytes and 48 derived lookup bytes. All 600 single-byte mutations and
six alternate CIE references fail comparison. The two-unit quicksort
still differs at 171 text bytes. Matching recovery metadata cannot
establish text identity. No new text registration or gate requested.
Review these data addresses for overlap before any accounting. The
personality implementation and whole-ELF placement remain open. Next
trace the allocator calls in the collector's finish_grow at 0x5c414d0.
