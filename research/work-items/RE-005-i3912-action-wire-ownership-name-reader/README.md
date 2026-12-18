# RE-005 #3912: complete broadcaster object-name reader comparison

Component: action-wire; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `120f0989056f10690d71bf72f5fde8537d040ba5`.
Precommit fetched main: `dba82df53ca269e66e579898747a55ef5c6aa3d6`;
1,484 changed research paths were checked, with no overlapping reader packet
or changed registry entry at this address.
Static inspection only; no captured code execution or emulation. New probe and
checks are MIT. No shared edits, registration changes or gate request.

## Distinct unresolved target

Prior worker packets established structural ownership, not a Rust comparison
of this reader. `git log --all` was checked, including pending `f0ea1d5c2`
(EVM MessagePack newtype) and `bb9724389` (MessagePack broadcaster map). Neither
is required or repeated here. The lowest-address structural reader in the prior
broadcaster-child packet is `0x1def2b0`. Its existing dependency comparison,
`node115-serde-mono2-vendored-crates-1def2b0`, remained **partial** on the base:
19 unequal bytes in five data-reference fields. The higher `0x1e22c50` reader
also has a comparison and is excluded. The seed catalogue contains no inferred
address seeds. These records guide selection; FDEs and caller bytes prove bounds.

This packet closes the **whole 455-byte reader**, with a fresh source build and
complete expected-name and panic-location objects. It does not add 455 previously
uncompared bytes. The existing partial archive's body hash is
`f58080182705aaa1ffb6ac4fc558c34c0f8cb7f6c7b08b6fd1e9336d3815aaf5`.
Its five open offsets were 182, 192, 232, 239 and 380. No old packet is changed.

## Observations and source-backed comparison

All coordinates are original ELF VAs, mapped to file offsets during replay.
`.eh_frame` and `.eh_frame_hdr` agree on `[0x1def2b0,0x1def477)`.
The direct call at `0x22ec719` belongs to the broadcaster value reader
`[0x22ec630,0x22ec9a7)`. The selected callee handles the object variant name and
colon; it returns selector 0/1 plus parser pointer or selector 2 plus error.
Its 455 bytes, complete direct-branch CFG, caller bytes, context hash and
relocated data pointers are retained in `observations.json`. This is bounded
inspection, not a new global caller census.

The independently authored `Name { Evm, Broadcaster }` probe instantiates
licensed serde/serde_json `VariantAccess<StrRead>::variant_seed`. Unit payloads
are harness-only: this helper completes before payload handling. Additional
probe wrapper shapes keep the generic reader out of line; their schemas are
not node claims. The helper's source body is compared in its entirety, without
padding, truncation, copied machine code or arbitrary normalization masks.

All 11 actual compiler relocations are retained (PC32, PLT32 or GOTPCREL).
Replay applies `S + A - P` to independently checked data bases and explicit
call-role placements, then requires **455/455 bytes equal** (415/455 raw source bytes equal). Source and linked
body hashes and every symbol/addend/offset are in `validation.txt`. Two empty
build directories must give identical reports. Whole linked-image identity
is not claimed: called helpers retain the gaps below.

Data closure, including relocation-resolved pointers:

- Both identifier strings: all 3 bytes of `Evm` and 11 of `Broadcaster` at
  `0x5eac0a` and `0x5eac0d`.
- Complete 32-byte expected-variant table at `0x642d130`: both pointer/length
  pairs and their complete string pointees, in compiler-derived order.
- Complete 24-byte Rust location at `0x64229e8`: filename pointer, length 60,
  line 570, column 9; all 60 bytes of its filename pointee are compared.

The initial 1.0.154 experiment matched nonrelocation instructions but emitted
line 597, so it did not close location data. The final build uses existing
licensed `src/global-constants/vendor/serde_json-1.0.152`. A declared compiler
`--remap-path-prefix` maps that directory to the target-observed build prefix
`/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json`; this changes metadata during
compilation, not target bytes or post-build data. Matching location information
does not uniquely establish the node's original crate revision.

Source and instructions agree on error ordering: unknown names are rejected
before scanning for a colon; recognized names scan whitespace then require a
colon, with EOF and non-colon errors distinguished. The complete generic helper
also includes string-scanner errors and cursor-overflow panic branches.

## Replay and checks

From repository root, no arguments, network or tracked-file writes:

```sh
python3 -B research/work-items/RE-005-i3912-action-wire-ownership-name-reader/replay.py
```

Requirements: Rust 1.95.0, cached locked dependencies, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33. Cargo is offline/locked, at most two jobs;
release opt-level 3, overflow checks, ThinLTO, saved post-LTO objects, v0 symbols.
Temporary builds use ignored `work/` and are removed. `--record` is an explicit
observation regeneration option, not the normal replay. `probe/Cargo.lock`
pins dependencies; no new dependency is introduced to shared source.

Replay checks both FDE boundaries and every direct branch target; rejects one
bit flip at each of 455 body offsets, seven data flips, five relocation-pointer
shifts and a shortened FDE. These bypass the global ELF hash. Start, last byte
and exclusive-end ownership controls are included. Python `need` checks remain
enabled with `-O`. Three Rust tests cover both selectors, escaped spelling,
all four whitespace bytes, each proper name prefix, per-character spelling
mutations, case/length changes, colon/EOF precedence and all proper prefixes
of two successful fixture records. These are source regression tests, not
captured-node differential execution or complete wire acceptance tests.

## Remaining gaps

The comparison closes this reader's code and two data objects, not its external
helper bodies. Fresh source/target extents are respectively: string scanner
614/619; peek-error 207/102; unknown-variant 139/139; position-fix 71/85;
overflow-panic 25/25. Equal extent is not identity. Calls are assigned by source
symbol role and retained target call-site/slot observations; three helpers
explicitly have unequal extents. The existing shared dependency comparisons
are not transferred as proof of these fresh callee builds.

Payload decoding, complete envelope acceptance, allocation/unwind closure,
all indirect callers and whole-node identity remain open. No denominator or
gate advances. A next useful task is closing the fresh StrRead scanner's five-byte
extent mismatch while preserving its source location and error call relationships.
Coordinator full-suite/catalogue review remains outstanding. Validation records
include the initial offline lock-resolution failure and the metadata mismatch;
neither is counted as success.
