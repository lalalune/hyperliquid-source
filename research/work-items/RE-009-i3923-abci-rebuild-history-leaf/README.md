# RE-009 #3923: history leaf storage insertion

Component: `abci`. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `988275069` on `codex/verified-round5-14`.

This adds independently authored Rust for the **leaf storage operation** to
`src/node115-raw-history-retention/leaf.rs`: import a validated 456-byte leaf
image, insert into a nonfull leaf, or redistribute a full leaf and return the
old pivot plus the right leaf and inserted position. It closes an implementation
gap left by the logical BTreeMap retention API. It does not replace that API's
allocator or integrate a new tree implementation.

## Prior work and distinct scope

The existing `RE-017-abci-root-tree-115` packet identifies nonfull insertion;
`RE-009-node115-root-history-leaf-split` checks 18 instructions and a Python
key-only model of the full split. Neither supplied this Rust data helper,
native leaf-image import/export, or payload/metadata tests. Inspection of
`git log --all` found prior worker commits for retention wrappers, mixed-map
splitting and replay selection; this is not those operations. Seed catalogue
has no inferred address seeds. Component catalogue assigns this crate to ABCI.
No matching `0x4c5f1b0` entry was found in `research/byte-windows.json`.

## Observations

All addresses are linked ELF VAs, not file offsets. `observations.json` checks
FDEs `[0x4c5f1b0,0x4c5fda6)` and `[0x51f32f0,0x51f3414)` and retains range
hashes, branch destinations and relocation identities. `target.txt` retains
193 instructions with bytes, including the leaf-storage prefix, nonfull return
and caller `0x51f3338 -> 0x4c5f1b0`. These are bounded CFG regions, not a claim
that the prefix is a complete native function.

- Values occupy eleven 32-byte slots at +0; parent pointer is at +352;
  keys occupy eleven qwords at +360; count is a 16-bit word at +450.
- Nonfull insertion moves the suffix of keys and values, writes the supplied
  key and all 32 digest bytes, then increments count. Parent metadata is untouched.
- Full insertion chooses old pivot indexes `[4,4,4,4,4,5,5,6,6,6,6,6]` for
  vacant positions 0 through 11. Suffix length is `old_count - pivot - 1`.
  It stages the old pivot's key and digest, copies the suffix, shortens the
  left node, and inserts into the chosen side. The promoted entry is not
  invariably the median of the final twelve entries.
- Right allocation size is 456 and its parent pointer is initialized to zero.
  Copy slot `0x64df508` binds to `memcpy`; overlapping moves at `0x64df568`
  bind to `memmove`. Allocation slot `0x64df480` has the relative relocation
  recorded in JSON; allocator implementation and runtime symbol interposition
  are not validated here.
- The native prefix continues at `0x4c5f4d7` into parent propagation; this
  helper stops before that operation. Native nonfull return triple is context,
  not the Rust adapter's ABI.

## Implementation assumptions and limits

Input count must be 0..11, active keys strictly increasing as unsigned u64,
position vacant and consistent with neighboring keys. The safe adapter checks
these before writing; its errors are not native panic/error identities. Digest
bytes are opaque, with no hashing or signature operations. Left inactive storage
and parent/index/padding bytes survive the selected stores. New right inactive
storage and padding are zeroed by this adapter but unspecified in the target;
only its active entries, count and null parent are compared.

The independently authored helper uses safe Rust slice moves. Allocation
failure, native pointer aliasing, parent insertion/splits/reparenting, native
return ABI, arbitrary corrupt tree traversal and whole-map behavior remain
outside scope. No captured executable runs. No normalized or raw compiler-to-
target identity is claimed; deterministic builds are a reproducibility check,
not binary identity. No gate changes or full issue completion claim.

## Reproduce and verification

From repository root, without arguments:

```sh
python3 research/work-items/RE-009-i3923-abci-rebuild-history-leaf/replay.py
```

Requires Python with pyelftools and Capstone (observed 5.0.7), rustc 1.95.0
`59807616e`, and the authenticated target. Writes only ignored `work/` and
Cargo build output. It does not rewrite evidence or source. It authenticates
the ELF before parsing, rechecks recorded bytes/FDEs/edges/relocations, builds
the actual crate twice at opt-level 3 with the same basename, runs the two
packet tests and all five existing crate tests (`cargo test --offline --locked
--manifest-path src/node115-raw-history-retention/Cargo.toml -j2`).

`offline.log` records success: 234 insertions (all sizes 0..11, all positions,
three unsigned key regions), invalid counts/order/positions, unchanged storage
on rejection, distinct payloads, promotion, inserted position and opaque parent
metadata. Two independently compiled source corruptions (wrong pivot and
zeroed digest) fail the insertion oracle. Five altered ELF instructions are
rejected by full identity verification; these are digest-guard controls, not
independent semantic execution. Expected splits are interpreted from the
listed target branches; neither tests nor static decoding execute the target.

`initial-build.log` preserves the initial reproducibility failure: differently
named output archives had different hashes. Using the same basename in two
separate build directories resolves it; the subsequent two-build hash is in
`offline.log`. Formatting source changed that hash as expected before final replay.
`make doctor verify` passed; verbose log stays in `work/worker14-round5/`.
No inventory/literal analysis was changed or interpreted, so `make reproduce`
was not required. Full suite/catalogue validation belongs to the coordinator.

Next question: recover parent propagation after `0x4c5f4d7`, including parent
edge indexes and root growth, before treating this leaf projection as a native
history-tree implementation.

Before commit, fetched `origin/main` at `d3234f7d7`; no changes to
`src/node115-raw-history-retention` relative to the base. Final `make verify`
and `git diff --check` passed.
