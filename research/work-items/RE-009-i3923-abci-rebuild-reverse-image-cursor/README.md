# RE-009 #3923: resumable raw-image history reverse cursor

Component: abci, history retention. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `28db14324bba70fec04fd2692ad2adbec7958044`.
Claim: independently authored Rust recovery of the normal-return borrowed reverse
step on valid native-layout images; **not native ABI or compiled-byte identity**.

## New increment and overlap

The earlier root-history-tree-retention-rank packet described traversal, and
`node115-w20-sysroot-mono-514dc20` already compares its standard-library body.
Neither is new coverage here. The raw-history-retention crate had a logical
BTreeMap policy and leaf/storage operations, but no resumable borrowed cursor
accepting the native 72-byte descriptor and 456/552-byte node images. This change
adds that operation in `src/node115-raw-history-retention/reverse_cursor.rs`,
compiled directly by the packet harness. The crate export remains pending. It can supply actual key/value locations to
the retention rank walk without converting the tree into another BTreeMap.
It does not repeat or restore the prior cascading-insert implementation.

`focused-records.json` retains the precise overlapping registry record and empty
seed-candidate record, bound to #115. No changing whole registry or crate is
pinned. The existing execution-history-selection adapter has different value
widths/layouts and returns an entire selected list; it is not this resumable
history cursor. New address/byte credit and gate changes: **zero**.

## Evidence and implementation

The original ELF-VA FDE is `0x514dc20..0x514ded5` (693 bytes, 135 decoded
instructions). `observations.json` pins its full hash, actual FDE offset, complete
internal branch targets, 24 semantics-bearing instruction spans, two panic
Locations and their GOT destinations. `original.txt` is compact raw disassembly.
Seven calls from the retention wrapper and the conditional tail branch at
`0x4e2a533` independently bind this helper to history retention. These are
focused xrefs, not a whole-node caller census. Replay verifies the FDE through
the actual `.eh_frame_hdr` entry and decoded `.eh_frame` record, not an inferred
function start or catalogue seed.

The implementation realizes the established traversal over opaque node IDs:
first-use right-spine descent, leaf decrement, repeated parent ascent, internal
separator return, and staging the rightmost leaf of the separator's left child.
Returned `Entry` identifies both key (+360 + 8*slot) and digest (+32*slot).
The cursor's front 32 bytes remain untouched; every successful step stores the
remaining count and back node/level/edge. Tests also cover the native low-dword
tag check: an already initialized back state preserves its tag's upper word,
whereas initial descent writes the full tag word to 1. Zero remaining returns
without accessing even a malformed tag or empty node map.

Names and the safe image API are authored abstractions, not recovered private
source types. Valid ordered trees, live backing storage and accurate remaining
counts are premises. Adapter validation rejects missing/truncated nodes, counts
above 11, invalid slots/heights and inconsistent backlinks. Errors are atomic
and explicit Rust results; native malformed-state paths instead reach panic
helpers after decrementing remaining. The adapter's rejection behavior is not
claimed as a recovered native error ABI. It does not allocate/free native tree
nodes, mutate node storage, validate global ordering or manage pointer lifetimes.

## Replay and controls

From repository root, with no arguments or networking:

```sh
python3 research/work-items/RE-009-i3923-abci-rebuild-reverse-image-cursor/replay.py
(cd research/work-items/RE-009-i3923-abci-rebuild-reverse-image-cursor && sha256sum -c MANIFEST.sha256)
```

Requirements: Linux x86-64, rustc 1.95.0, Python, pyelftools and Capstone 5.0.7.
The full captured artifact is only read and SHA-256 authenticated. Rust flags
are `--edition=2024 -Coverflow-checks=yes --test`, with opt-level 0 and 3.
One compiler runs at a time. Only independently authored Rust tests execute.
Replay output goes under ignored `work/reverse-image-cursor-replay/`.

Four tests pass in both modes. The independent recursive ascending-location
oracle checks 3,042 entries across 11 trees, with widths 0, 1, 5 and 11 and heights
through 9 (including the native eight-level unroll boundary). It checks returned
locations, every digest lane, exact staged leaf/edge, remaining count, untouched
front state, repeated exhaustion and immutable nodes. Additional cases cover
resumed internal cursors, unsigned 0/high-bit/MAX keys, the fiftieth reverse
prefix and resumption, and malformed images/links/counts. Too-large remaining
count is rejected when traversal exhausts its root; zero count short-circuits.

Seven independently compiled mutations must fail those tests: key offset,
digest stride, remaining decrement, parent-slot offset, preceding child,
staged level and full-qword tag comparison. Static checks reject individual
mutations of all 693 original bytes and an extended body via the pinned body
hash. Those hash controls authenticate input; they are not semantic differential
execution. `results.json` and `offline.log` retain exact outcomes and versions.
Two isolated absolute checkout layouts replay the same controls using only this
packet, the new Rust source and a symlink to the authenticated target.

## Validation and limits

Passed: baseline `make doctor verify`, `make reproduce`, no-argument replay, two isolated
path replays, the existing crate's locked offline Cargo tests with two jobs,
manifest checks and `git diff --check`. Initial development controls caught an
incorrect fixture total and a verifier assumption about the six-byte conditional
tail branch; both were corrected without weakening controls. Full suite and
catalogue verification remain with the coordinator. Final `make verify` initially
rejected the new `lib.rs` export because an older packet pins that file. The
export was removed; no prior manifest was changed. The new module is therefore
validated through the standalone packet harness, not exposed by the library.

No native execution, emulation, network, signing, allocator failure test, new
crate, generated-file edit or full identity claim. This safe adapter is not
layout-identical Rust codegen: compiler-to-target byte comparison is not measured
for this implementation. Allocator/panic bodies, LSDA identity, complete
retention publication and whole-ELF identity remain open. Library export requires
a coordinated update of prior source manifests and is not part of this increment. Next: join this cursor
to a separately validated native-layout split/publication implementation.
