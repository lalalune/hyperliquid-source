# RE-006 #3915: consuming priority-tree materialization

Component: orderbook. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`, supplied coordinator/w10
snapshot. Independent MIT Rust and bounded static comparison. No captured
execution/emulation, whole-function identity or gate claim.

## New result and selection

This closes a concrete downstream ownership question from
`RE-006-node115-book-level-map-prune`: helper `0x5ba3a60` consumes the detached
priority-tree iterator into newly allocated 24-byte rows. It copies the two
key fields and value, then drains the iterator before publishing the vector.
Its exception paths distinguish the original iterator, a backup descriptor,
and the actively consumed iterator. These observations support ownership
transfer rather than a borrowed snapshot, conditional on helper contracts.

Only the prior map-prune README references this helper in the supplied snapshot;
its internals were expressly unresolved. No registered comparison overlaps the
641-byte FDE. Catalogue seed-candidates contains no inferred address seeds.
The previous priority-reset packet at commit `c2c77f422d8377edb813219a61b7e2ec3441a297`
is absent from this older snapshot. Its six files were recovered unchanged
under ignored `work/worker21/previous`; its complete replay passed with only
ROOT redirected to the current checkout. Original raw evidence remains in that
commit. No proof drift was found; reset semantics are not new credit here.

## Original observations

All coordinates are ELF virtual addresses. Complete FDE
**`0x5ba3a60..0x5ba3ce1`**, FDE record `0x13c5110`, CIE `0x103d604`,
LSDA `0x3fac1c`. `records.json` preserves the 641 original bytes, their file
mapping/hash, complete call census and LSDA, selected instruction facts, helper
hashes and all four call-slot RELATIVE relocations. Decoding begins at the FDE
start. No whole-text incoming-xref census is claimed.

- The level-maintenance caller at `0x518ea6b` calls this helper after detaching
  root/count at level +0x58/+0x68. Its full owner is
  `0x518e690..0x518f039`. Whole-owner register-write checks establish RBP as
  `rsp+0x20` (iterator) and RBX as the level receiver, assuming SysV preservation.
  Caller output goes to `rsp+0xc0`, then capacity/pointer/length to level
  +0x50/+0x58/+0x68, with head +0x60 zero. This caller context was known;
  the materializer body and cleanup below are the new evidence.
- Input descriptor is 72 bytes; count is +0x40. The allocation size is
  count*24, guarded by unsigned count <= `0x555555555555555`, exactly
  floor(isize::MAX/24). Zero count uses pointer 8 and capacity 0. Nonzero
  allocation calls slot `0x64df480` (RELATIVE target `0x6355830`). Null return
  selects error handling with alignment 8 and the requested size. Overflow
  instead supplies zero in EDI. Slot `0x64df498` resolves to `0x141e264`.
- The function saves vector `[capacity,pointer,0]` at rsp+8 and two copies
  of the iterator at rsp+0xa0 (reserve backup) and rsp+0x20 (active iterator).
  If the reread count exceeds initial capacity, `0x5963a10` receives the vector,
  zero length, count, alignment 8 and element size 24. The live pointer/length
  are then reloaded. With a valid stable iterator count this reserve arm is
  not expected to execute; malformed/racing descriptors are not safe fixtures.
- Loop `0x5ba3b70..0x5ba3bb9` calls `0x51da3a0`. A zero first result qword
  terminates. Otherwise the node pointer and returned index select value
  `node+0xb8+index*8` and key qword/dword `node+index*16` / `+8`.
  Destination stores are row+0 (u64), +8 (u32), +16 (u64); stride is 24.
  The four padding bytes at +12 are not copied. No comparator is called here;
  private key names and ordering cannot be inferred from this function.
- Completed length is saved, then a second loop calls the same helper until
  empty. The returned descriptor receives length at +16 and capacity/pointer
  at +0/+8. There is no source-tree pointer in the returned descriptor.
  The tree-node release behavior itself remains delegated to the iterator.

### Exception ownership

The following are actual half-open LSDA ranges, conditional on a call unwinding.
They are not claims that allocation failure normally unwinds.

| Protected range | Pad | Cleanup before resuming |
| --- | --- | --- |
| `0x5ba3a94..0x5ba3a9a` error handler | `0x5ba3cb0` | Drain original input via saved R14; no vector yet |
| `0x5ba3b70..0x5ba3b7b` row iteration | `0x5ba3c5e` | Drain active iterator rsp+0x20, then release vector |
| `0x5ba3bd0..0x5ba3bdb` final drain | `0x5ba3c59` | Release vector without another drain |
| `0x5ba3c08..0x5ba3c1f` reserve | `0x5ba3c2e` | Drain backup rsp+0xa0, then release vector |

Vector release at `0x5ba3c83..0x5ba3ca2` skips zero capacity; otherwise it calls
slot `0x64df4a0` → `0x635de30` with pointer, capacity*24, flags 0, then resumes
at `0x63f0a50`. Cleanup iterator calls have action-1 routes to slot `0x64df4c0`
→ `0x1680cab`; interpretation as panic-in-cleanup is inferred by correspondence.
The raw allocation call `0x5ba3aaa` has no local LSDA row. Its non-unwinding
contract is not independently proved. No rollback of the caller's detached tree
or earlier level mutation is established.

## Independent implementation and comparison

`candidate.rs` defines the complete standalone function
`materialize(IntoIter<Key,usize>) -> Vec<(Key,usize)>` as consuming collection.
Key is a representative repr(C) u64/u32 record. Standard-library collection code
is licensed Rust dependency code; no inferred private source was copied.
There is no artificial Cargo graph, inline assembly or transplanted code.
The comparison-only allocator calls external malloc/sdallocx and is never
linked or executed. Authored tests use the System allocator instead.

Two fresh sequential rustc 1.95.0 builds are identical in body, relocations,
LSDA and helper hashes. Complete source extent is **631 bytes**, versus target
**641 bytes**: raw identity is false. Five explicit paired regions cover
**306 target bytes / 295 source bytes / 64 non-NOP instructions**: initial
vector/backup state, active iterator/copy loop, final length store, output
publication and vector cleanup. Every instruction in those regions is compared.
Stack regions are mapped by role; pre-loop capacity register is renamed;
branch destinations map to explicit roles; call operands resolve to checked
slots or relocations. NOPs alone are ignored. Data field offsets, widths,
strides, conditions and non-NOP operations are never masked.

The rest of the target is bounded static evidence, not compiled equivalence.
The source has a separate allocation-shim call, different reserve ABI, peeled
final drain and outlined iterator cleanup. Primary source LSDA routes and
cleanup receivers are checked; the outlined drop helper remains unproved.
Target iterator `0x51da3a0..0x51da74a` is 938 bytes, source iterator 922 bytes;
identity is explicitly **not established**. Both hashes are retained.
Allocator, reserve, iterator, personality, external call contracts and valid
nonaliasing native structures remain assumptions. No whole-ELF comparison.

## Replay and controls

From repository root, offline, no required arguments:

```sh
python3 -B research/work-items/RE-006-i3915-orderbook-ownership-tree-materialize/replay.py
(cd research/work-items/RE-006-i3915-orderbook-ownership-tree-materialize && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, pyelftools, GNU objdump 2.42, rustc
1.95.0 (59807616e 2026-04-14). Parser hashes and versions are in records.json.
Rust edition 2021, opt-level=3, panic=unwind, emit=obj; tests opt-level=2.
All builds are sequential, temporary outputs under ignored work/. Replay
rechecks retained observations; `--capture` is authoring-only.

Two Rust tests check layout plus **75 allocation/content fixtures**: zero, one,
node-capacity boundaries 10/11/12/13, 31/32/33, 127/128/129, 255 and 1024;
whole, front-consumed, back-consumed, both-ended and exhausted iterators.
Keys include high-bit/all-ones fields. Ledgers check all remaining tree
allocations released exactly once, one disjoint output allocation of n*24
(or none for empty), exact rows/capacity, and final output-only release.
These tests exercise authored Rust, not the capture. Malformed native pointers
are never executed. Runtime unwind behavior is not tested.

598 of 601 byte mutations across paired regions are rejected with digest guards
bypassed; three accepted controls are equivalent NOP encodings and are listed.
Three relocation-kind changes and 43 static operand changes are rejected.
28 actual LSDA lookup endpoints and seven changed-pad controls pass, along with
nine integer allocation-limit controls (no giant allocations). Two separately
compiled mutants, reversed iteration and omitted first row, fail the fixture
test. These checks establish comparison sensitivity, not a target runtime oracle.
`checks.txt` retains actual replay output.

## Verification and remaining gaps

Baseline `make -j2 doctor verify` failed in verify_packets on existing
`src/clearinghouse/src/margin_tiers.rs`: packet file digest mismatch. That file
is untouched. Final independent doctor/verify outcomes are in verification.txt;
verbose logs stay under work/worker21. No inventory or literal-pool analysis
was interpreted; make reproduce is inapplicable. Full suite and catalogue
remain coordinator-owned. No shared registry, source or gate changes.

During authoring a transient VA reader selected the wrong section because of
an incorrect upper-bound expression. Unique section containment and FDE checks
corrected it before capture. An initial object reader shadowed its symbol with
a section variable and raised KeyError(st_size); preserving symbol size fixed
it. Neither failed attempt produced accepted records or weakened checks.

Remaining: full-function structural/byte identity, iterator/reserve/allocator
closure, action/personality semantics, private key identity/order, exceptional
rollback, and the full level/cancellation operation. Next bounded task: compare
the complete owning iterator `0x51da3a0`, including its node release paths.
