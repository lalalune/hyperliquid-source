# RE-012 · #3921 · Who owns a dropped fileSnapshot request?

Worker B, Info API (`info-api`), Linux x86-64 node #115 only.
ELF `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `3483a634ba9cdf32ecf21f2831f5073bf8270604`. The shared checkout
advanced to `b796ac147b2f6bf74a207912dc972869861e0ea7` with the same
`fp-info-api.json` digest. All addresses below are unrebased ELF VAs.

**One Rust object reproduces the constructor, both polls, both boxed
destructors and the argument destructor together.** In the outer poll the
two calls to the argument destructor have different ownership conditions.
If allocation failure unwinds after the move, cleanup drops the stack
copy once. The frame copy is skipped. On the normal path the installed
inner poll returns ready, so the existence of a service state 3 cancellation
case does not establish a suspension point for this query.

## Why this edge

The [parent proof](../RE-015-node115-whole-info-api-proof/) already placed
`0x29ebca0` and six direct helpers. The [service drop](../RE-015-i3921-info-api-service-drop-115/)
and [role and auction](../RE-015-i3921-info-api-role-auction-drops-115/)
packets also cover that dispatch. The prior i3921-a/b and pair-a/b packets
concern userStarState, value writers, extraAgents and diagnostic names.
The shard has 428 rows, with 590 first-party Info API windows across the
registry, 109 raw-equal and 589 relocation-qualified at the original base.
The identity gate is open.

The [Wave 2](../RE-015-node115-stream-f-logic-wave2-byte-matches/) outer poll
uses a dummy single-string destructor. Its inner match comes from a separate
Copy type. The [S64D](../RE-015-node115-info-api-s64d-future-drop/) and
[argument](../RE-015-i3921-info-api-snapshot-arg-drop-115/) models reproduce
the drops but report a 365-byte poll versus 456. The [reference placements](../RE-012-i3921-info-api-reference-placements/)
leave four outer fields and one inner field open. [Relocation wave 2](../RE-011-i3921-info-api-relocations-wave2-115/)
separately assigned the scope call and two argument calls. This comparison
uses the actual compiler symbols for both sides of the ownership transfer,
including the inner vtable and switch. No claim of discovering those three
previously assigned destinations.

## Implementation and comparison

[snapshot.rs](snapshot.rs) replaces the Wave 2 dummy in a scratch copy.
It uses the [typed request](../../../src/hl-node/src/info_request.rs)
field set and [batch 11](../RE-015-node115-info-api-identity-batch-11/)
argument grouping. Its 64-byte argument owns an output path at +0, a
nested query at +24 and a height flag at +56. The inner closure captures
the handler before the argument and defers using the borrowed context
until after obtaining the metadata reference. The private constructor
allows rustc to propagate the outer vtable to its consumer. The zero-sized
reply with an empty Drop follows Wave 2. These source choices are inferred.

| Full FDE, exclusive end | Role | Object equal | Base equal | RELA | Placed equal |
|---|---|---:|---:|---:|---:|
| 0x29799d0..0x2979a79 | inner poll | 146 | 166 | 6 | 169/169 |
| 0x297dfe0..0x297e1a8 | outer poll | 399 | 442 | 15 | 456/456 |
| 0x29ec020..0x29ec065 | argument drop | 61 | 61 | 2 | 69/69 |
| 0x29ee240..0x29ee28b | inner drop | 67 | 67 | 2 | 75/75 |
| 0x29efee0..0x29effbb | outer drop | 199 | 199 | 5 | 219/219 |
| Five existing rows | | 872/988 | 935/988 | 30 | 988/988 |

Zero raw-equal unlinked objects among these five. All 868 bytes outside
the 30 four-byte ELF fields agree. Explicit placement gains 53 equal
positions over the live baseline. [candidates.json](candidates.json) retains
the prior rows for replacement only. No new code extents. The constructor
at 0x297ca50 (166/185 raw) and boxed helper at 0x29e1c90 (118/130 raw)
also match after placement. Both already have equal registered bodies and
receive no credit. Each snapshot body has a unique compatible same-length
indexed FDE. The shared helper has 87 among 585. Its use is fixed by the
service drop and completed service poll edges.

[verify.py](verify.py) uses PC32, PLT32 and GOTPCREL with signed little-endian
`S + A - P`, addend -4 in code. Each binding comes from a compiler reference.
The runtime slot is unique in .got for each established runtime VA. The
unwind stub jumps through the named JUMP_SLOT. Diagnostic roles use unique
target Location records for abci_state_info_handler.rs at 81:12, 82:16
and 127:12. The model's source locations differ. The known
[lock scope](../RE-001-node115-foundation-lock-info/) at 0x29d2110 is an
external binding. Both transfers reach 0x2a41780, which calls 0x273bd20
twice and 0x29ec020 at 0x2a41e3b. No displacement from either poll is
used as its own binding. All placed code bytes are compared without masks.

| Data VA | Bytes | Independent check |
|---|---:|---|
| 0x6001dc | 16 | First three compiled state destinations locate the table uniquely in aligned .rodata. Check all four PC32 cells including resume. |
| 0x6442700, 0x6443030 | 32 each | Locate each vtable by unique RELATIVE drop referent. Predict the poll from the other object relocation. Check sizes 96 and 112, alignment 8. |
| 0x645d8, 0x65388 | 48 each | Reconstruct both Elf64_Rela records per pair from the compiler's R_X86_64_64 references with zero addends and the code placements. |

These five data candidates total 176 file bytes. Four zero-filled pointer
words (32 bytes) are dynamic fields, leaving 144 comparable data bytes.
Their relocation records are compared in full. The two-build result also
checks all seven frame records after assigning the target CIE, function
and LSDA addresses, plus all five compiler exception tables. Frame and
exception bytes are supporting evidence only.

## Observed control flow

* Vtable 0x6441e80 pairs 0x29ebca0 with 0x29738e0. State 3 at +0xb3
  selects 0x29ebd24 via 0x600a70. The call at 0x29ebd38 passes the
  +0xd0/+0xd8 pair to 0x29e1c90, whose 0x29e1ca6 calls slot zero.
  The constructor call at 0x2976bba and LEA at 0x2976bc9 supply this
  pair for fileSnapshot. The service calls slot +24 at 0x2973f73.
* Outer state zero owns the argument. The signed test against
  0x8000000000000002 skips both niche values. A nonempty allocation for
  the optional coin is released before the path. Zero capacities skip
  the corresponding free. The inner state-zero destructor has the same
  order. Outer state 3 would instead drop its +0x58/+0x60 box.
* On initial poll, 0x297e006 clears +0x69 before allocating the 96-byte
  frame. The exception row [302,16,419,0] routes an unwind from the
  allocation error call to 0x297e183. 0x297e189 drops RSP. The zero
  flag branches at 0x297e192 past the second drop at 0x297e197. State
  2 is stored before resuming unwind. An unwind from the inner poll
  goes to 0x297e16b instead and calls 0x29e1c90 on the inner box.
* At 0x2979a49 the inner poll stores state 1 and clears EAX before
  its sole return. The outer test of AL at 0x297e0b2 takes the ready
  path, drops the inner box, stores state 1 and returns zero. The
  service's ready branch at 0x2973f78 drops the outer box at 0x2975724.
  This conclusion assumes the installed pair, ordinary returns and a
  well-formed initial frame. It excludes swapped implementations.

## Reproduce

From repository root on Linux x86-64, using installed rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.14.10, pyelftools 0.33, Capstone
5.0.7, Bash and taskset, run

```sh
set -eu
p=research/work-items/RE-012-node115-i3921-step2-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --edition 2021 --check "$p/snapshot.rs" "$p/fixtures.rs"
bash -n "$p/build.sh"
python3 -B "$p/verify.py" --audit
```

Omit `--audit` for the historical replay. It uses the pinned original shard
digest, with local `git show` at the base commit if that file has changed.
The optional audit reads live registries and calls the repository's code
and data comparators. Only `--record` regenerates the three evidence files.
The verifier builds twice serially in fresh directories under
`work/i3921-step2-b/`, then builds a plain-result control. It never invokes
a previous packet's build script or touches its sources.

[build.sh](build.sh) uses Wave 2's locked libc 0.2.191, tikv-jemallocator
0.6.0 and tikv-jemalloc-sys 0.6.1 Rust sources from the checked-in vendor
trees. It follows the [object build precedent](../RE-004-node115-i3908-pair-b/build.sh)
with opt-level 3, overflow checks, 16 codegen units, one CPU, linker-plugin
LTO on libraries and ThinLTO on the static archive. There is no C allocator
build or final executable link. An early check had identical selected
objects but differing intermediate hashes. Remapping the temporary directory
to /build made the Rust libraries and entire archive repeatable too.

[fixtures.rs](fixtures.rs) uses a separate single-threaded System allocator
observer. Only this independent Rust executable runs. It drops an unpolled
outer or inner box or polls once and drops the completed outer box. The
36 cases cross referrer, absent coin, empty coin and allocated coin with
0, 1 and 100 path bytes. Each trace records variant, path capacity, stage,
frame size and ordered deallocation events. Each event is a 12-bit
`size * 16 + alignment` value, printed together in hex without leading
zeros. For example `131641608708` means coin 19, path 100, inner 96,
outer 112. These synthetic tests cover ownership only. They skip the
actual state access, snapshot write and transport.

## Evidence

- Change types: non-ui
- Test results: [validation.log](validation.log) records the offline commands, two identical builds, 36 passing traces and comparison controls. The coordinator runs shared repository checks.
- Proof of change: [records.json](records.json) preserves raw object bytes, hashes, comparison offsets, actual relocation symbols, original FDE and LSDA records, disassembly, call sites, controls and traces. [placed.bin](placed.bin) is the computed output for the five code and five data proposals.
- Runtime logs: [validation.log](validation.log) covers static comparison and synthetic Rust tests. No captured program ran. No network or external issue queries were used.

The plain `()` variant emits a 448-byte outer poll, loses the +0x69 flag
and retains just one call to argument drop. The verifier rejects a change of
the frame ownership flag from zero to one, that short extent, each of 38 shifted bindings including
support bodies, a changed LSDA, a swapped poll and one bit change per
data byte. This does not establish the original reply type or demonstrate
a real allocation failure. Source attribution, allocator implementation,
the complete unwinder, CIE personality, lock internals and whole-node
identity remain open. No registry, gate, shared source change or patch
requested. The next question is whether the 80-byte captured operation can
replace the lock stand-in while preserving both transfers to 0x2a41780.
