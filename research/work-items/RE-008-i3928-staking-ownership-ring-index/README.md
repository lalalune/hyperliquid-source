# RE-008 #3928: link-map wrapped lookup and replacement ownership

Component: staking. Sole target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Static inspection only; the executable programs here are independently authored
Rust. No captured instructions are executed or emulated. New work is MIT.

## Question and overlap

Does the link-map compact lookup return a physical slot or a logical index,
especially at the wrap seam, and how does replacement preserve row ownership?

The prior [map-in-record packet](../RE-008-node115-link-staking-map-in-record/README.md)
binds the live map to record +0x40a0 but explicitly leaves heap writes outside
its record-word analysis. The [logical transition packet](../RE-010-link-staking-state-115/README.md)
covers request/finalize and 21-byte replacement but excludes physical map layout.
The [second-write packet](../RE-008-node115-link-staking-second-write-exits/README.md)
binds the 32/64 conversion gates and call closure. The
[disable-trader packet](../RE-010-node115-disable-trader/README.md) uses this
lookup with synthetic instruction interpretation; that interpreter was neither
used nor run here. No prior Rust split-ring comparison was found among the
packets referencing 0x4559130. Catalogue seed-candidates.json contains no seeds.
This packet adds the seam/index contract and its normal replacement consumer;
it does not reclaim the previously mapped calls or conversion thresholds.

## Direct evidence

All coordinates are ELF VAs, ends exclusive. Actual .eh_frame FDEs delimit
lookup `0x4559130..0x455936b` (571 bytes) and writer
`0x3ce1080..0x3ce15ad` (1,325 bytes). Both decode completely from their FDE
starts. observations.json retains body hashes, 95 instruction anchors and all
17 direct lookup CFG branches. selected-disassembly.txt contains their original
bytes and decoded operands. No normalization masks are applied.

* Lookup loads length at +24, capacity at +0, head at +16, and data at +8.
  The zero-length branch bypasses comparisons and returns `(rax,rdx)=(1,0)`.
* `0x4559150..0x4559163` subtracts capacity from head when head >= capacity,
  computes the first physical span `capacity-head`, and selects the contiguous
  path when length is at most that span. The model below assumes a canonical
  valid ring with head < capacity (or an empty zero-capacity ring).
* For a wrapped ring, `0x4559172` compares the key at physical slot zero
  against the query. The import is GLOB_DAT `0x64dfb50 -> memcmp`, length 20.
  Equality branches at `0x455918a` directly to the shared return: rax is zero
  and rdx receives the first span's length. This is the seam's logical index.
* A less-than result (normalized 0xff at `0x4559190`) selects the second
  physical span. Its binary search uses the loop at `0x45592d0`, halves the
  remaining size, keeps the candidate unless comparison is greater, and adds
  the first span at `0x4559356`. A greater-than seam result selects the first
  span through `0x455928d`; its search loop is `0x4559200`.
* Each slice search returns tag zero on equality, otherwise tag one with
  insertion index `base + (last_key < query)`. Both use 20-byte memcmp and
  41-byte rows. First-span results need no logical offset. Every return
  copies the logical result index into rdx at `0x4559359`.
* The selected call xref is writer `0x3ce1208 -> 0x4559130`. A miss at
  length >=64 takes conversion; a hit, even at length 64, does not take
  that branch. The compact miss passes rdx as the insertion index to
  `0x4546140` at `0x3ce1317` (callee semantics are outside this packet).
* Compact hit `0x3ce1344` bounds-checks index against length. Instructions
  `0x3ce134d..0x3ce1372` calculate
  `data + 41 * (head + index - (head + index >= capacity ? capacity : 0)) + 20`.
  Thus the selected value is in the row owning the searched key.
* The shared replacement tail `0x3ce14a0..0x3ce14ca` first copies the old
  21 bytes to the return buffer, then copies the incoming 21 bytes to the
  selected value. The overlapping 16-byte and 8-byte accesses cover offsets
  0..20 exactly. It does not write the key, adjacent rows, or the map header.
  The caller-provided return/value buffers must satisfy ordinary nonaliasing
  ownership assumptions. Tag 3 is written only on the separate insertion
  return at `0x3ce153d`; replacement returns the old value instead.

The lookup's only calls are the five memcmp import calls (including seam
selection); no allocation or state write occurs in this helper. This is a
bounded xref/CFG analysis, not an all-callers census. Tree lookup, insertion,
conversion, allocation and exceptional paths remain with the earlier packets.

## Independent model and controls

probe.rs implements the inferred normal split-ring algorithm and replacement
selection. A separate linear walk over logical indices supplies expectations;
no expected results are supplied to lookup. Keys are unique and sorted in
logical order, differing at byte 0, 9, or 19. Capacity is one of
0,1,2,3,7,31,32,33,63,64,65,80; every valid head, length and interleaved
hit/miss query is checked. Empty, full, contiguous, wrapped, seam equality,
end insertion and exact wrap arithmetic are included. Replacement checks old
values, every key and every untouched row, including spare physical slots.

The native instruction anchors are independently decoded after each one-byte
mutation; all 95 changed instruction/operand tuples differ from their frozen
expectations with image/body hash gates bypassed. These are pin-sensitivity
controls, not an instruction interpreter or a semantic proof of each mutation.
Six wrong Rust models compile and then fail the linear-reference assertions:
physical seam index, omitted second-span offset, reversed seam comparison,
wrong insertion index, strict wrap comparison, and ignored last key byte.

Two optimized rustc builds reproduce identical model executables. This is
model-build determinism only. No source-to-target byte identity, ABI match,
complete helper closure, native runtime equivalence, or full identity credit
is claimed. The physical target row is 41 bytes; the Rust Row is our model.

## Reproduce and results

From the repository root, Linux x86-64, Python 3.12, Capstone 5.0.7,
NumPy, and pinned rustc 1.95.0:

```sh
python3 -B research/work-items/RE-008-i3928-staking-ownership-ring-index/replay.py
make -j2 doctor verify > work/worker35/doctor-verify.log 2>&1
```

replay.py writes temporary outputs only under work/worker35/ring-index-replay.
check.py reuses the earlier second-write packet's Image parser and repository
ELF/FDE tools, authenticates the complete target, and compares observations.json.
`--write` explicitly regenerates evidence; ordinary replay never does so.
Offline logs record tool versions and build digest. Results: 4,391,808 model
comparisons, 2,129,277 replacements, 32,169 seam hits, six compiled incorrect
models rejected, 95 instruction controls distinguished. make doctor verify
passed. Full-suite/catalogue checks belong to the coordinator. No inventory
or literal analysis was changed or interpreted, so make reproduce was not run.

Development failures: the initial checker name inspect.py shadowed Python's
standard module; it was renamed check.py. The first reversed-direction control
made an incomplete Rust match and failed compilation; it was replaced with a
reversed comparison that compiles and fails assertions. Neither failure counts
as a successful control. Temporary original logs remain under work/worker35.

The initial git pull and first retry fetch failed with
`fatal: fetch-pack: invalid index-pack output`. The pre-commit fetch and
subsequent fast-forward pull succeeded. No staking/link-staking packet or test
changes intervened since the initial source base. Final verification base: `8c8afa0b93dc9747fbf5c51559119e6772b4530f`.
Original failures remain in work/worker35; they were not counted as passes.

No gates, registries, shared source or earlier packets change. Remaining gaps:
full native compact insertion/conversion and tree ownership, original ABI,
all callers and any unlink operation are unproved here. Next bounded question:
bind 0x4546140's successful insertion shifts to the same logical insertion
index, including wrap and shorter-side movement, without assuming its contract.
