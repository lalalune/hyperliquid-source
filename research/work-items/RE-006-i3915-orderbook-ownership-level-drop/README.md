# RE-006 #3915: empty-level destructor closes index and queue ownership

Component: orderbook. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `432db8c9373b55616a0158da5f6b7e5af638032c`. Precommit fetch:
`cf51c042c7d695aca6412205b9bdc4dca3e42913`; its comparison catalogue still
has no entry for this helper, and none of 244 changed packet READMEs names it.
Independent MIT Rust implementation and complete structural helper comparison.
No target execution/emulation, raw-byte identity, or gate change.

## Resolved gap and selection

The lowest wrapper in this worker's earlier release-dispatch packet is
`0x58e1400`. Its direct call at `0x58e1aed` reaches **`0x5946f70`**, the destructor
of a successfully removed empty level. Existing `book-level-removal` explicitly
left that destructor's contract open. It is absent from the checked comparison
catalogue, and the foundation alt-L1Map packet only names its call edge.
All-branch history includes preserved worker-21 commits `aac0b73d9` and
`9e08e82ff`; neither implements this helper. The owned kind-name constructor,
recursive result destructor, collector and callback are not repeated here.
Seed-candidates contains no inferred address seeds.

New result: the level owns **two independent allocations/collections**. Its
priority index at +0x50 is destroyed first; its queue at +0x30 is destroyed
second, including when the index iterator unwinds. Empty queue length does not
suppress releasing reserved storage. The level's links and aggregate fields
are not recursively followed or released. Removing a level does not make the
slab's order storage an owned child of this destructor.

## Original evidence

Coordinates are ELF virtual addresses. Full FDE **`0x5946f70..0x5947063`** is
243 bytes / 68 instructions. `records.json` retains original instruction bytes,
FDE/CIE coordinates, complete decoded body, LSDA, slot relocation, caller window,
source comparison and dependency hashes. All decoding starts at FDE boundaries;
only the complete helper and the 56-byte caller window are retained.

- At `0x5946f7c..0x5946f88`, `neg` overflow selects exactly signed-MIN as the
  tree tag. For every other valid capacity, zero skips index deallocation;
  nonzero releases pointer +0x58 with size **capacity * 24**, flags zero.
- The tree uses root +0x58, height +0x60, count +0x68. A null root initializes
  an empty iterator. A live root initializes both iterator ends, with cursor
  zero. The 72-byte iterator is consumed through `0x51da3a0` until the first
  returned qword is zero. The helper does not inspect returned key/value data.
- The queue at +0x30/+0x38 is released iff capacity is nonzero, with size
  **capacity * 32**, regardless of queue head and live length.
- The deallocator slot `0x64df4a0` is an ELF RELATIVE relocation to `0x635de30`.
  The source comparison names this boundary `sdallocx(pointer,size,0)`.
  Allocator implementation identity is not newly established.
- LSDA `0x3d9130` covers `[0x5947000,0x594700b)` with cleanup `0x594703f`.
  This covers the iterator call at `0x5947006`. Cleanup releases the queue
  using the same capacity/pointer/stride and calls `_Unwind_Resume`.
  There is no index-retry or outer level-allocation release in that cleanup.
- Caller `0x58e1aba..0x58e1af2` first tests the unlink empty-level bit, then
  removes the saved key from the saved side map via `0x4dded40`. A returned
  dword tag exactly 2 skips destruction; otherwise the stack result at
  `rsp+0xd0` is passed to this helper. All ten instructions are replay-checked.

## Implementation and comparison

`candidate.rs` uses a native-layout 0x80-byte representative: opaque links,
`VecDeque<[u64;4]>`, a manually dropped ring/tree index and opaque totals.
Its `Drop` destroys the index before ordinary Rust field cleanup destroys the
queue. `Key` is a 16-byte representative, not a recovered private type.
No external crates, Cargo graph, hand assembly or transplanted instructions.
The comparison allocator is deliberately non-executable (allocation returns
null); tests instead use an auditing System allocator. Only authored tests run.

Two fresh rustc 1.95.0 builds produce identical body/relocations/LSDA. The
source helper is **276 bytes / 74 instructions**, so byte identity is false.
The structural comparator accounts for every instruction in both bodies:

1. Six paired regions compare all instruction mnemonics and operands, with
   branch destinations checked against named corresponding blocks. Stack
   iterator offsets differ by 24 bytes; non-stack field offsets are unmasked.
2. The target loop and source's first-call-plus-loop expansion are checked in
   full. Both call `next(out,iterator)` at least once, retest the returned first
   qword, and repeat precisely while nonzero. The source output scratch is at
   rsp+0, iterator at rsp+24; target output is rsp+72, iterator at rsp+0. Neither
   reads scratch before `next` initializes it. Extra NOPs have no side effect.
3. All six source relocations have checked offsets, kinds, addends and roles:
   three deallocator calls/tail calls, two iterator calls and unwind resume.
   Five corresponding target call/tail destinations are checked exactly.
4. Source LSDA independently routes both iterator call sites to the queue
   cleanup, with the first entering a two-byte jump to that same cleanup.
   Target half-open LSDA endpoints and the source call coverage are checked.

This is a **complete structural comparison conditional on the callee contracts**,
not a machine-code identity result or an end-to-end proof. There are no arbitrary
operand masks, but instruction encoding, local branch displacement, scratch
placement and the explicit loop expansion are normalized. The loop rewrite is
small enough to inspect in `TL`, `SL` and `PAIRS` in replay.py.

The iterator FDE `0x51da3a0..0x51da74a` is already registered as a complete 938-byte
sysroot match (`node115-w20-sysroot-mono-51da3a0`); no new credit is requested.
This packet's own generated iterator is 922 bytes and has not been proved
identical. Its Rust BTreeMap contract is assumed at this boundary, with the
observed native iterator layout; matching that dependency from this build is
still a gap. Queue/index element types are drop-equivalent representatives;
original type names, comparison ordering and private source declarations remain
unknown. Inputs must be valid owned, non-aliasing Rust collections. Invalid
capacities or cyclic/corrupt trees are not dereferenced by the tests.

## Replay and controls

From repository root, without arguments, offline:

```sh
python3 -B research/work-items/RE-006-i3915-orderbook-ownership-level-drop/replay.py
(cd research/work-items/RE-006-i3915-orderbook-ownership-level-drop && sha256sum -c MANIFEST.sha256)
```

Default replay authenticates the target and compares retained records without
rewriting tracked files. Fresh temporary builds use ignored work/ and are removed.
`--capture` is authoring mode only. Builds are sequential (one job), rustc 1.95.0,
edition 2021, opt-level 3/panic=unwind for comparison, opt-level 2 for tests.
Python/Capstone/compiler and parser hashes are recorded. Initial independent
inspection used GNU objdump 2.42. No inventories or literal pools are interpreted;
`make reproduce` is not applicable to this packet.

Three Rust tests check native offsets/niches, **168 allocation fixtures**, and
queue cleanup during an injected index failure. Fixtures cover both index forms,
empty/reserved-empty, wrapped rings, multiple tree heights and queue capacities.
Every live allocation is released exactly once, index releases precede queue,
and opaque links/totals survive unchanged. Unwind injection occurs before index
release in test-only code; the test reclaims that index separately. It tests the
Rust cleanup mechanism, not malformed-target execution or a real allocator panic.
A separately compiled omitted-index-release mutant fails the allocation ledger.

The structural checker rejects 473 one-bit non-relocation byte mutations and
six changed relocation kinds. Two mutations at target +0x8d/source +0xa9 preserve
Capstone's NOP decoding and are explicitly accepted/whitelisted; these are not
claimed detected. Genuine source relocation contents are not compared as final
linked addresses. Full original target digest and retained records remain pinned.

`checks.txt` preserves successful offline output. `make doctor verify` passed
before authoring and after the packet was added (10,061 manifests / 72,965
entries). Verbose logs are in `work/round8-21/doctor-verify.log` and
`work/round8-21/final-doctor-verify.log`.
Exploratory builds had unequal extents: opt-level 2 kept Drop out of line;
disabling loop rotation changed inlining; an attempted `-enable-loop-peeling`
LLVM option was rejected. No experimental flags are in the final replay.
The initial all-byte mutation check exposed the two equivalent NOP encodings;
they remain visible rather than being counted as rejected controls.
Replay also passed from a separately populated checkout layout under
`work/round8-21/relocated-checkout`, with copied packet/parser files and a hardlink
to the authenticated target. This checks path independence without networking
or executing captured code. Full suite/catalogue remain coordinator-owned; no
shared files change.

## Remaining work

Recover the full preceding level-maintenance helper `0x518e690`, or close this
build's iterator/deallocator dependency identity. This packet does not establish
whole unlink rollback, result-builder equivalence, whole-orderbook identity,
allocator behavior, or a full-scope acceptance gate.
