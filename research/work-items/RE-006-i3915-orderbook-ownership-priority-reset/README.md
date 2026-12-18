# RE-006 #3915: priority reset replaces the index but retains queue storage

Component: orderbook. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2ebe0cd1d76501f989f9c9251794657670d54b6`.
Independent MIT Rust plus a bounded structural comparison. No captured target
execution/emulation, full-function equivalence, byte identity or gate claim.

## Question and selection

What happens to index and queue ownership after the common level-maintenance
helper advances its cached slab cursor? Prior `book-level-link-advance` and
`book-level-map-prune` packets leave downstream effects open. The prior worker
commit `540466aa2` implements whole-level destruction at `0x5946f70`; this packet
covers a distinct operation which keeps the level and queue allocation alive.
The earlier `priority-level-and-books/expiry` packet and current
`src/node115-orderbook/src/priority_level.rs` already model logical clearing
from sibling `0x23fea20`. They do not compare this native reset region or its
exceptional replacement stores. That logical behavior is not new credit here.

Checked current source, catalogue, all retained worker-21 branch tips, and
packet address searches. No registered window overlaps `0x518e690..0x518f039`
on the base, and no prior README/Rust source names the reset/cleanup addresses.
Seed-candidates has no inferred address seeds. This is a new native ownership
and compiled-region proof, not another expiry algorithm implementation.

## Original observations

Coordinates are ELF virtual addresses. Owner FDE `0x518e690..0x518f039`
spans 2,473 bytes. Decoding starts at that FDE boundary. Selected reset plus
cleanup is **`0x518ef4f..0x518f039`: 234 bytes / 52 instructions**; this is
an internal region, not a standalone function. `records.json` retains its
original bytes, instructions, complete owner hash/FDE, LSDA, caller/context
windows, allocator relocation and source comparison. No whole owner dump.

- Cancellation wrapper FDE `0x58e1400..0x58e1f34` calls the owner at
  `0x58e1a59`, supplying R12 as the level in RDI. The owner copies RDI into
  RBX at `0x518e6aa`; a whole-owner register-write check establishes that
  RBX remains the receiver, conditional on normal SysV callee preservation.
- Direct incoming reset branches are `0x518edc9`, `0x518ef2e` and
  `0x518ef45`. Invalid successor handling at `0x518ef47` clears level +0x20
  and falls through. These occur after the first cursor link publication at
  `0x518edad/0x518edb1`. Initial invalid-slot handling at `0x518e6d6`
  instead proceeds to ring processing, without this reset. The preceding
  timestamp calculation and full path feasibility are outside the comparison.
- At `0x518ef56`, NEG overflow distinguishes exactly signed-MIN, the index
  tree representation. Other valid capacities use CF to skip deallocation
  when zero; nonzero capacity releases pointer +0x58 with **capacity * 24**
  bytes and flags zero through slot `0x64df4a0`.
- Tree root, height and count are at +0x58/+0x60/+0x68. Null root initializes
  an empty iterator. Otherwise both iterator ends hold that root/height,
  with zero cursor. The loop calls `0x51da3a0` at least once and continues
  while the first returned qword is nonzero, ignoring the yielded contents.
- At `0x518efe3`, the index becomes `[0, 8, 0, 0]` at +0x50..+0x68:
  empty ring, alignment-eight dangling pointer, zero head/length. Queue
  length +0x48 and head +0x40 become zero. Queue capacity/pointer +0x30/+0x38,
  slab links, and aggregates are untouched by this region. There is no
  queue allocation release, slab unlink or order-object destruction here.
- LSDA `0x392c84` covers `[0x518efd0,0x518efdb)` with cleanup
  `0x518f018`, including iterator call `0x518efd6`. Cleanup installs the
  same empty index and resumes unwinding, **without clearing the queue**.
  The owner has no other cleanup range. In particular conversion call
  `0x518ea6b` does not enter this cleanup.

## Independent implementation and comparison

`candidate.rs` implements index assignment to `Index::Ring(VecDeque::new())`,
then `queue.clear()`, using a representative native 0x80-byte Level. Its queue
items are 32-byte drop-free records, and its ring/tree index items are 24-byte
representatives. Private type names and key ordering are not recovered by a
destructor comparison. No external crates, invented Cargo graph, assembly,
transplanted machine bytes or source copying from inferred private code.

Two sequential rustc 1.95.0 builds produce identical body/relocations/LSDA.
The standalone source is **283 bytes / 67 instructions**, so raw identity is
false. Six paired regions compare every mnemonic and operand after explicit
normalization: iterator scratch is target rsp+0x20/source rsp+0x18; receiver
RDI at source entry equals saved RBX; branch destinations map to named blocks;
XORPS/XORPD zeroing and MOVUPS/MOVUPD unaligned stores are equivalent bitwise
operations here. The reordered JO/JNO split is checked explicitly. Every
instruction in the source ABI prologue/epilogue is also checked.

The target single loop and source first-call-plus-loop expansion are fully
checked: each calls next at least once, tests only the first output qword,
and repeats exactly while nonzero. Output scratch is target rsp+0x68/source
rsp+0; it is not read before the call. Target continuation to `0x518e6de`
loads the newly zero queue length and branches to the checked owner epilogue,
corresponding to source return.
Both source iterator call sites have LSDA routes to index replacement, one
via a checked two-byte trampoline. All four source relocation offsets,
types, addends and roles are checked, as are target call destinations.
No arbitrary field-offset or operand masks are applied.

The allocator slot is an ELF RELATIVE relocation to `0x635de30`, modelled as
`sdallocx(pointer,size,0)`. That allocator's implementation is not proved here.
The target iterator FDE is `0x51da3a0..0x51da74a` (938 bytes); this build's
iterator is 922 bytes and **not compared/proved equivalent**. Both hashes are
retained. Consequently the structural result is conditional on the iterator
and allocator contracts, valid non-aliasing native collections and SysV ABI.
The comparison allocator is non-executable; only authored System-allocator
tests run. No captured code or allocator is linked into a test.

## Replay and controls

From repository root, no arguments, offline:

```sh
python3 -B research/work-items/RE-006-i3915-orderbook-ownership-priority-reset/replay.py
(cd research/work-items/RE-006-i3915-orderbook-ownership-priority-reset && sha256sum -c MANIFEST.sha256)
```

Replay authenticates the complete target and rechecks retained records without
rewriting them; `--capture` is authoring-only. Fresh builds use temporary paths
under ignored work/. Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42 and rustc
1.95.0; parser hashes are recorded. Rust edition 2021, opt-level=3,
panic=unwind, emit=obj; tests use opt-level=2. Builds run sequentially.

Three tests cover layout/niches, **84 allocation fixtures** across ring/tree,
zero/reserved-empty/wrapped buffers and multi-node trees, and injected index
unwind for both forms. Allocation ledgers prove index releases exactly once,
queue storage retained until Level drop, repeat reset allocates/releases
nothing, and links/aggregates remain unchanged. Unwind tests preserve the
entire queue and install empty index; their test-only Drop panic occurs before
field cleanup. They test Rust assignment cleanup, not a malformed target
iterator or cleanup of its partially consumed tree.

The checker rejects 513 of 517 one-bit-per-byte controls and four changed
relocation kinds. Four equivalent normalized encodings remain accepted:
target offsets +0x7f/+0xa4/+0xd9 and source +0xa9 (NOP or equivalent zeroing).
These are retained explicitly, not counted as rejected. Two separately
compiled mutants fail the allocation test: retaining the old index, and
releasing the queue allocation instead of clearing it. Five target LSDA
endpoint controls distinguish inclusive start from exclusive end.

`checks.txt` preserves successful output. Initial caller-edge capture failed
because its selected window stopped immediately before the call; extending
through the complete call at `0x58e1a59` corrected the boundary. No assertion
was weakened. Initial authorized fetch completed after a concurrent retry
reported shallow.lock; the lock was left untouched.

No inventory or literal-pool interpretation; `make reproduce` is inapplicable.
Full suite/catalogue remain coordinator-owned. No shared source or registry
changes. Remaining gaps: full 2,473-byte helper, expiry arithmetic, conversion
and prune contracts, this build's iterator identity, allocator behavior,
unwind personality, complete cancellation rollback and whole-book identity.
Next: close the tree-to-ring materializer `0x5ba3a60` ownership contract.

Replay also passed from a separately populated checkout layout beneath
`work/round9-21/relocated-checkout`, with the four parser modules and a
hardlink to the authenticated target. The retained snapshot has no absolute
checkout paths. Initial `make -j2 doctor verify` passed; final logs are under
`work/round9-21/final-doctor-verify.log`.

Precommit fetch succeeded at `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
The 114 changed packet READMEs contain no reset-address overlap;
the fetched comparison catalogue contains no overlapping owner window.
Final `make -j2 doctor verify` passed (10,456 manifests / 75,539 entries);
manifest checks and `git diff --check` passed.
