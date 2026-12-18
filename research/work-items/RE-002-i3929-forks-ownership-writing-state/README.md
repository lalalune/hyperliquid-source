# RE-002 #3929: Writing state and boolean callback fork attribution

Component: RR02 private fork dependency provenance. Target: Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
Independent Rust is MIT; no captured or compiled probe execution, emulation,
networking, registry changes or gate changes.

## Bounded missing proof

The encoder-kind packet left both intermediate Writing implementations
uncompared. This packet reconstructs them with an independently declared
four-state enum containing an Encoder (Kind and a boolean). Searching existing
packet READMEs for both addresses found only that preceding packet. The earlier
ThinLTO census and seed records are leads, not ownership or function-boundary
proof. Replay independently checks the authenticated ELF, FDEs and instructions.

The preceding HeaderMap packet at commit `f71340401514c99b029e8e5ccb19dc2053ecfa0c`
is absent from this coordinator snapshot. Before selecting this new gap, its
three replay inputs were extracted into ignored work and replayed with only
the repository-root discovery adjusted for that temporary location. Its full
saved observations reproduced exactly. Its original evidence is preserved in
Git; no duplicate HeaderMap packet or new coverage is claimed.

## Observations and inference

Complete original ELF VA ranges:

- Vendor-context Writing: `0x2e70900..0x2e70c07` (775 bytes).
- Private-fork-context Writing: `0x2e8ccc0..0x2e8cfc7` (775 bytes).

Each body has a four-entry signed-relative jump table. Its initial tag
normalization maps Kind tags 0, 1 and 2 to Body, then tags 3, 5 and 6 to Init,
KeepAlive and Closed. The unused niche value 4 also indexes Body but is not
a valid constructed state. The compiler's complete table relocation targets are
checked against target instruction boundaries, not masked away. Seven independently compiled static objects witness all states, including
Length(0) and Length(u64::MAX), without running a constructor. Other tag
values are outside the model's valid Rust enum ABI; their behavior is not
claimed.

Body formatting uses `Encoder`, `kind` and `is_last`. The parent code accesses
the flag at offset 16 and supplies a reference through a 32-byte Debug vtable
(size 8, alignment 8). The corresponding complete 53-byte callback dereferences
that reference, chooses `true` or `false`, and tail-calls the shared
Formatter padding helper. Both target callbacks are freshly compiler-compared.
Their ranges are `0x2e744d0..0x2e74505` (vendor) and
`0x2e8b010..0x2e8b045` (fork). File offsets, FDE bounds, bytes and relocations are in
`observations.json`.

The incoming fork/vendor distinction reuses and revalidates eight specific
instruction-boundary callback loads from the encoder-kind packet. Each containing
FDE has the appropriate embedded Hyper panic Location path. The outgoing Kind
vtable pointers must resolve to `0x2e705d0` (vendor) or `0x2e8c990` (fork).
This closes the previously uncompared intermediate implementation and binds
the boolean callback to each consumer group. Generic Rust callback semantics
are not exclusive fork ownership or evidence of a unique source revision.

## Comparison and controls

`model.rs` has no dependencies or embedded target bytes. Replay builds two
positive probes and two compiler negatives sequentially with rustc 1.95.0,
edition 2021, opt-level 3, checked overflow, ThinLTO, save-temps,
inline-threshold 300 and tail-dup-size 0. These are sufficient experimental
flags, not proven production flags. The initial default-threshold experiment
produced a nonmatching 400-byte parent; it is not counted as a match.

Across these four complete FDEs, **1,408/1,408 non-relocation bytes match**
out of **1,656 total bytes**. Raw object equality is **1410/1,656**.
This is a bounded compiler comparison, not new catalogue coverage or whole
dependency identity. Controls reject 1,408 instruction-byte mutations,
214 parent relocation-byte mutations, 382 data-byte mutations, 10 wrong
edge/boundary bindings and eight changed extents. Two further parent
relocation mutations reach identical punctuation bytes and survive the
content check; both are explicitly retained.

Only actual emitted four-byte PC32/GOTPCREL instruction relocation operands
are normalized. Literal data, complete jump-table destinations, vtable headers,
Kind method bindings and shared formatter helper destinations are separately
checked. Two fresh positive builds must have identical selected code, data
and relocation records. Target complete extents must equal source extents.
All unmasked instruction bytes, referenced unrelocated data bytes and parent
relocation bytes receive individual corruption controls. Mutations reaching
identical duplicate punctuation are recorded as content-equivalent survivors,
not falsely reported as rejected. Their changed addresses differ from the
committed full replay record. Other controls include
shortened/extended bodies, wrong Kind binding and shifted jump destinations.

Two compiler negatives resolve distinct ambiguities:

- Renaming Closed to equal-length ShutIt leaves the parent machine instructions
  unchanged but fails the referenced six-byte label comparison.
- Changing the flag from bool to u8 also leaves parent instructions unchanged:
  Kind supplies the enum niche. The complete referenced formatter comparison
  rejects the u8 candidate. Parent code alone cannot establish a boolean field.

Exploratory checker failures are retained in `verification.txt`: an initially
incorrect expected padding-helper address, the incorrect hypothesis that u8
would change the parent, an uncaught out-of-mapping corruption exception, and an overstrong expectation
that every relocation mutation must change referenced content.
These were corrected without widening code masks.

## Replay and limits

From repository root:

```sh
python3 -B research/work-items/RE-002-i3929-forks-ownership-writing-state/replay.py
(cd research/work-items/RE-002-i3929-forks-ownership-writing-state && sha256sum -c MANIFEST.sha256)
git diff --check
```

No required arguments. Python 3, pyelftools, Capstone and pinned rustc must be
installed. Temporary builds go under ignored `work/worker47-writing/`.
Replay imports static ELF and disassembly helpers from the preceding
encoder-kind/decoded-length packets and `tools/x86_115.py`; it uses no
interpreter or execution engine. Exact output must match the committed record.

`make doctor verify` reached a pre-existing packet digest mismatch for
`src/clearinghouse/src/margin_tiers.rs`; verification is **failed**, not waived.
The task permits no changes to that source or its packet. `make reproduce`
passed. Full suite/catalogue verification remains coordinator-owned.

The compared code includes ordinary/alternate Debug paths and error propagation.
This is static compiler evidence, not runtime formatting tests. Padding-adapter
vtable method bodies, shared formatter helpers, final writer dynamic dispatch,
exception metadata and transitive helper identity remain open. Those helpers
are bound and hashed, not rebuilt here. No unique Hyper version, private revision,
whole-crate graph, global incoming-reference census, whole-ELF identity or new
acceptance gate is claimed. Next: reconstruct the still-unqualified padding
adapter methods or a version-sensitive non-formatting operation.
