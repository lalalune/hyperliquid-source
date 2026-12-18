# RE-001 #3914: pending-removal tree lower bound

Component allocation: **l1-shared**; helper implementation ownership: **rust-alloc**.
Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `b3b10d332` (full revision in validation.txt). Static inspection only.
No gate, registry or first-party byte-credit claim.

## New bounded proof

The lowest-address caller in worker 39's preceding removal-fold packet is
`0x3d96e50..0x3d97260`. Its pending-removal pass calls the dependency
helper **`0x35c0cf0..0x35c0f14`** at `0x3d96f32` and `0x3d970fb`.
This packet supplies a source-backed comparison of that helper, including
its previously unchecked four-entry dispatch table and both import references.

Overlap review: upstream `84cc96043` already compares the caller and deadline
iterator and records this helper's non-relocation bytes diagnostically. Its
`check_helper` masks relocation fields without resolving the lower-bound table
or memcmp. The new increment here closes those four body references and all
four table entries, with independently replayed corruption controls. It does
not claim a new discovery of the caller or helper's basic byte match. Reviewed
origin tip and previous worker branches are recorded in validation.txt.

Two fresh offline Rust builds reproduce all **532/532 non-relocation bytes**
of the complete 548-byte target FDE; 532/548 bytes are raw-equal. The remaining
16 bytes are four actual linker relocation fields. No instructions, target
bytes or source bodies are placed or patched into the probe. Both build
`.text` hashes and all comparison records agree.

`probe/src/main.rs` independently expresses pending-owner cleanup using
`IndexMap<Address, BTreeSet<(Address, NaiveDateTime)>>`, `retain`, and an ordered
removed-address set. This instantiates the licensed Rust 1.95.0 standard-library
`btree::navigate::NodeRef::lower_bound` helper. Existing MIT `found::Address`
and allocator boundary shims are reused read-only from the agent-prune probe.
The helper match validates its layout and comparison specialization, not the
original private type names or the complete cleanup caller.

## Original observations

All addresses are ELF virtual addresses; records.json gives file offsets,
actual `.eh_frame` FDEs, hashes and exact linked relocation records.
observations.asm retains every helper instruction with bytes and two compact
caller slices. Boundaries come from FDEs and the complete compiled STT_FUNC,
not comment seeds. Both caller paths guard a null root and pass discriminant
**2**, which follows the leftmost edge through every internal level without
reading the search key. This is an unbounded start of pending traversal.

The other helper arms compare the complete 20-byte address using `memcmp`,
then a signed 32-bit date word at key +20, unsigned seconds at +24 and unsigned
nanoseconds at +28. Keys have stride 32; node count is at +0x16a and child
pointers start at +0x170. Thus the pending tree is ordered by address before
deadline: an early future deadline cannot terminate the whole cleanup scan.
The helper returns a leaf edge (node pointer, zero height, edge index).

The table at `0x797c7c` has four signed relative entries resolving to helper
offsets `0x31`, `0xfc`, `0x1d7`, `0x1f1`. All four source entries have real
PC32 relocation records and resolve to exactly these instruction boundaries.
The last two arms select leftmost/rightmost descent; the first two implement
inclusive/exclusive search and update the descent state on equality.

Only body displacement fields +36 and +467 (PC32 table references), and
+153 and +310 (GOTPCREL `memcmp` references), are normalized. The target import
slot is `0x64dfb50`; both source and target resolve to undefined `memcmp`
through GLOB_DAT. Actual PC32 section-symbol addends are retained, not replaced
with invented -4 addends. The direct and register-indirect comparator calls
are both accounted for. There are no other helper calls in this body.

## Replay and independent controls

From repository root, without arguments or tracked-file writes:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-pending-lower-bound/replay.py
```

Requires Python, Capstone, pyelftools, pinned rustc 1.95.0 and the existing
vendored dependencies. Cargo is offline/locked, release opt-level 3 with overflow
checks, ThinLTO and `--emit-relocs`, at most two jobs. Build products/logs use
ignored work/. Only newly compiled Rust tests execute; the node never executes.
The existing ELF reader is reused with its source hash pinned in records.json.
Source hashes, full body comparison, table bytes and the original FDE records
are replayed. Linked addresses can change with checkout-path metadata; replay
checks every resolved endpoint afresh and retains raw per-run records in work/. Changing checkout path also passed using a relocated copy of the required
inputs. Replay uses fresh temporary build directories and an empty Cargo home.

Three independent Rust tests use sorted/deduplicated Vec filtering as oracle:
empty/singleton trees, lengths through 1,024, inclusive/exclusive/equality and
unbounded ranges, all 20 address-byte positions with high-bit controls, dates
through NaiveDateTime MIN/MAX, one-nanosecond boundaries, 256 owner/deadline
patterns, duplicate removals, stable owner compaction and repeat-call idempotence.
Tests check source behavior; complete binary comparison connects only the
lower-bound helper to #115. The separately built test binary is not claimed
byte-identical. Invalid pointers/trees are outside Rust collection contracts.

1,167 negative controls reject every single-byte mutation in both complete
bodies and both dispatch tables, shifted bases, truncated bodies, incorrect
import bindings and changed relocation types, widths and addends. Table controls also reject
missing/duplicate/extra entries, shifted entry positions and changed symbols. Global
artifact authentication is bypassed only for these in-memory sensitivity tests.

## Limitations and next step

The initial timestamp-removal candidate at `0x39139b0` has equal 592-byte extent
but only 494/584 non-relocation bytes match. records.json preserves every
mismatch offset; it is **not** normalized away or credited. The full caller and deadline iterator are outside this packet's claim;
upstream `84cc96043` supplies their separate comparisons and explains the
iterator register-selection mismatch retained here. Removal callee closure,
caller unwind behavior, other/indirect callers, allocator internals, libc
`memcmp`, CIE identity and whole-component identity remain outside this proof. The helper has no LSDA; no broader unwind claim is made.

`make doctor verify`, `make reproduce`, focused replay and relocated replay
passed; exact results are in validation.txt and offline.log. Full suite and
catalogue validation remain assigned to the coordinator. No imported source,
existing packet, shared file or registry changes. Next bind the caller’s remaining tree-drop and allocation closure using
the upstream caller comparison; this packet does not establish complete
pending-removal identity.
