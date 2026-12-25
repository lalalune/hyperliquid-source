# RE-001 #3906 — Who releases the selected-key batches on unwind?

Foundation utilities, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference `dc7c6d5ba60cecbd22782c937491a5092797f091`.
Only this packet changes. The sibling selection-order traced insertion
from 0x44dcef1. This follows the failure paths using the actual exception
tables and an independently compiled Rust ownership model.

## Evidence

All addresses are ELF VAs. records.json contains complete FDE body bytes,
readelf ranges, FDE augmentation bytes, three language-specific data
areas (LSDA), decoded call-site rows, unplaced compiler bodies and relocations.
The LSDA pointers are signed displacements from the augmentation field.
Call-site rows are function-relative start, length, landing pad and action.

* At 0x457c740 the caller's 64 bytes move to +0x40 on the stack. A copy
  of the first 24 bytes goes to RSI, the remaining five words are addressed
  via RDX, and RCX receives length. The producer call at 0x457c7b3 lands
  at 0x457c8dd on unwind, skipping list cleanup and joining set cleanup.
  Within that producer the call at 0x457d9e6 lands at 0x457da47. It calls
  0x4534c70, checks capacity, and on nonzero capacity releases the input
  storage with size capacity times eight at 0x457da66.
* Each list node is 40 bytes. The loop detaches its successor, clears
  the backlink and frees the current node before handing the vector to
  0x3d3a190 at 0x457c85b. The insertion at 0x3d3a1da has landing pad
  0x3d3a20e. It skips zero capacity, otherwise releases capacity times
  32, then resumes. The outer pad at 0x457c8e2 saves the remaining head,
  tail and decremented length. It drops that remainder at 0x457c8fb,
  drops the set at 0x457c905 and resumes at 0x457c90d. Action 1 on the
  set cleanup selects the indirect panic path at 0x457c912.
* The nested destructor at 0x4591b90 uses the same 32-byte vector stride
  and 40-byte node size. The common GOT slot 0x64df4a0 has RELATIVE
  addend 0x635de30. The panic slot 0x64df4c0 has addend 0x1680cab.
  The resume PLT entry 0x63f0a50 uses JUMP_SLOT 0x64ee178.

## Reproduce

From the root with work/ present, Python 3.12.3, Capstone 5.0.7, GNU
readelf 2.42 and Rust 1.95.0 (59807616e, LLVM 22.1.2) run

    d=research/work-items/RE-001-i3906-btree-key-collector/batch-unwind
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Use --emit to regenerate records.json. The MIT probe combines the parent
probe.rs allocator, sibling selection.rs and batch.rs. Exact flags and
combined source digest are recorded. No Cargo dependencies, link, captured
execution or runtime unwind experiment. The producer is an external stand-in.

## Implementation and comparison

Two fresh ThinLTO builds agree. Of four complete compiler functions,
zero raw-equal, one qualified (remaining list, 153/157 raw, GOTPCREL +34
resolved to 0x64df4a0), three unmatched. Set drop has 18 differences
outside six relocation fields over 849 bytes. The collector is 488 vs
472 bytes and fill is 174 vs 161. No aligned comparison for unequal
extents. The collector uses a different stack frame and fill emits a
tail jump on normal deallocation.

Separately, from each first nonzero landing pad to the symbol end,
both cleanup regions qualify. These are independently bounded by the
source and target call-site tables. No parent credit is implied.

| Target range, end exclusive | Rust offset | Raw | Four-byte fields relative to pad | After S-4-P |
| --- | --- | --- | --- | --- |
| 0x457c8dd..0x457c918 | 0x1ad | 44/59 | PLT32 31,41,49 and GOTPCREL 55 | 59/59 |
| 0x3d3a20e..0x3d3a231 | 0x8b | 27/35 | GOTPCREL 23 and PLT32 31 | 35/35 |

All 94 single-position low-bit changes break placed comparison, including
the six fields. Narrowing the row to 24 bytes breaks list drop. A changed
landing offset fails the call-site mapping. The logged output retains
the distinct source and target table offsets and lengths.

## Limits and controller handoff

No gate request. The list drop and inner fold already have registrations.
Only the outer 59-byte cleanup region is a potential new subrange if the
controller accepts separate LSDA regions. Prefer the full 472-byte body
once recovered. Destination binding supplies no further helper identity.
Exact capture semantics, producer implementation, type information,
complete exception metadata, vtables and whole ELF remain open. Next
check the producer return convention and stack reuse around 0x457c7b3.
