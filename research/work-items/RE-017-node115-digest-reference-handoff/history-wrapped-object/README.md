# RE-009 #3923 ABCI wrapped history drops from one Rust object

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 6ad2e786d7c4d7d97a58bd1689f22a6719f30187. Static ELF VAs.

## Reproduce

Run at repository root with Python 3.12.3 assertions enabled,
Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0. The object
uses the compile-only allocator in ../history-iterators/layout.rs.
Never link or run it. No Cargo dependencies.

    set -eo pipefail
    q=research/work-items/RE-017-node115-digest-reference-handoff/history-wrapped-object
    python3 -B "$q/check.py" | diff -u "$q/results.log" -

## Evidence

Change types: non-ui

Proof of change: ../history-wrapped compared the target with sizes
from a System-backed probe. Here both Rust functions come from
one object, including the actual four queue-to-row relocation edges.
The two ordinary edges at +0x7d and +0xad bind to the same Nested
section. The two remaining edges are cleanup-only. The object has
two release relocations at +0xb7 and +0x183. Both reference the
external sized release. The target uses a call at 0x57db0e1 and a
tail jump at 0x57db190 through slot 0x64df4a0.

Runtime logs: results.log preserves complete FDE and section bytes,
hashes, build flags, relocation records, visited offsets and per-capacity
hashes over ordered visits and calls. Object offsets use synthetic
section bases equal to the corresponding target starts for decoding.
Only the nested and release operands are resolved for path replay.
Other calls remain unresolved and would fail if reached.

## Implementation and comparison

Two builds agree on extracted sections and relocations. Of two bodies,
zero raw matches, one normalized-only and one unequal extent.
0x585c6e0 agrees on 262/294 raw and 294/294 after clearing nine
four-byte relocation fields checked by ../demotion-deque/compare.py
against type, offset, destination and addend -4. No other masks.
0x57db080 spans 362 bytes against 428 from Rust. No truncation.
The object spills size and alignment at rsp+8 and rsp+16 and uses
a call followed by a local return for the second release. Its first
multiply writes rax in place. The replay preserves that input and
allows only these two stack slots for the extra stores.

Test results: all head and length combinations for the ten capacities
in the log, with four phases cycling through the four combinations
of live flat allocations. Both paths agree with the expected physical
order and release triples on 6,260 cases, 75,308 row visits and
75,308 releases per side. Six object byte flips and a redirected
row relocation fail. The previous mixed history log also replays.

## Results and limitations

This validates flat alternatives on normal return only. The static
model starts after frame setup and abstracts register restoration.
The slot binding represents a release ABI assumption. No allocator,
tree-arm, exception or whole-ELF closure. No registration or gate
requested given existing node115-rsc-585c6e0 coverage. Next resolve
the two Rust tree-drop edges at +0x91 and +0x157 against the inline
target loops calling 0x51dfbc0 and 0x51dda90.
