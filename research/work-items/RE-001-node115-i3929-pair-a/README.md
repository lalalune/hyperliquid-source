# RE-001 #3929 · Can the extraAgents reader fit its complete 262-byte frame?

**Yes.** For `info-api` window `node115-info-extra-agents-reader-2b7c650`,
the prior Rust build reproduces 263 bytes. Two new object builds agree and
give **234/262 bytes equal raw and 262/262 after placement**. One window
examined, zero raw-equal windows, one equal after relocation, zero remaining
unmatched in this probe. The [candidate shard](candidate.json) preserves the
original mismatch and offers one replacement at the same address. No gate change.

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting HEAD `c4db87ea0eec8e557ab3191dcd55b63777366089`. Shared checkout
HEAD at replay `847db11145576bce72a6d590773ac9ff9b2f2e98`. The same
[prior candidate](../RE-012-node115-m-info-api-a/candidate.json) and
[MIT reader](../RE-012-node115-m-info-api-a/reader.rs) remain in both.
The checkout was changing during the audit. This result is tied to the
candidate ID, full bodies and hashes, independent of aggregate counts.

## Reproduce

From the repository root, offline, with Python 3.14.10, Capstone 5.0.7,
GNU binutils 2.47 and rustc 1.95.0 (59807616e, LLVM 22.1.2) installed locally.

```sh
p=research/work-items/RE-001-node115-i3929-pair-a
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
objdump -d -Mintel --start-address=0x2b7c650 --stop-address=0x2b7c760 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2a4f580 --stop-address=0x2a4fc4b artifacts/node/115/hl-node
```

The verifier uses temporary files under `work/i3929-pair-a/`, one rustc
process and one codegen unit at a time. It checks the prior source hash and
combines its ABI declarations and test module with [reader.rs](reader.rs)
in scratch. The build needs only the pinned sysroot. No Cargo graph or
production link is involved. Only the synthetic Rust test executable runs.
The optional `--record` switch regenerates [reader.bin](reader.bin),
[records.json](records.json), [placed.bin](placed.bin) and [candidate.json](candidate.json).
Default replay compares all four files.

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.log) records the platform,
commands, toolchain, object hashes, six passing fixtures and negative controls.
Repository-wide make checks belong to the coordinator.

Proof of change: The verifier rebuilds the registered mismatch and preserves
it separately. [Raw records](records.json) include both full symbols, target,
placed bytes, each relocation, helper hashes, frame bytes and a failing build.

Runtime logs: [validation.log](validation.log) covers static comparison and
local synthetic tests. No captured executable, network or chain actions.

### Observed boundaries and calls

ELF VAs use exclusive ends. Header index 37168 points to FDE `0x1186110`,
covering `[0x2b7c650,0x2b7c756)` at file offset `0x2b7b650`. Ten INT3
bytes precede the next frame at `0x2b7c760`. Full instruction decoding of
the caller FDE `[0x2a4f580,0x2a4fc4b)` gives direct calls at `0x2a4f6d1`
and `0x2a4f80c`. These are selected xrefs. The seed catalogue has no entries.

The lookup uses state + 0x46a8. A miss returns (0,8,0). A hit loads count
at +16 and shifts it left six. The unsigned branch at +0x3a skips the
failure call for sizes through 0x7ffffffffffffff8. Zero size skips allocation
but reaches the fold. The source end uses count times 56. The output stride
is 64. The [row projection](../RE-012-info-extra-agents-fold-115/README.md)
supports interpreting the returned words as capacity, pointer and length.

| RELA offset | Kind | Destination VA | Interpretation |
|---|---|---|---|
| 0x19 | PLT32 | 0x4716a30 | IndexMap lookup |
| 0x40, 0x87 | GOTPCREL | 0x64df498 → 0x141e264 | raw_vec error, align 0 or 8 |
| 0x71 | GOTPCREL | 0x64df480 → 0x6355830 | jemalloc allocation |
| 0xcd | PLT32 | 0x294a930 | row projection |
| 0xfa | PLT32 | 0x23124e0 | partial vector cleanup |
| 0x102 | PLT32 | 0x63f0a50 | _Unwind_Resume PLT |

## Implementation and comparison

The new allocation helper returns a Result carrying the failure alignment.
Two Rust cold-path hints influence block layout on lookup miss and after
the size guard. They are code generation choices. Actual branch frequencies
and original source syntax remain unknown. The old long JA and late error
block become a short JBE over the failure. The miss jumps to the shared
epilogue after the fold. The raw body is the entire STT_FUNC with no padding,
truncation, masks or target byte edits.

The verifier binds compiler symbols to the addresses above, checks each
decoded target call and applies signed 32-bit `destination - 4 - field_VA`
only at the seven zero-filled RELA fields. It checks both GOT slots through
R_X86_64_RELATIVE and the PLT jump through JUMP_SLOT at `0x64ee178`.
It rechecks six archived helper windows against their own FDEs and target
bytes, including the fold's four placements and the personality routine.

The 32-byte CIE at `0x103d604` agrees after placing its reference to slot
`0x64efa28` (relative relocation to `0x5cad7b0`). The 64-byte FDE agrees
after setting the CIE distance and PC-relative function and LSDA fields.
The LSDA at `0x26a240` agrees raw for 20 bytes. Its cleanup range
`[+0xc4,+0xd1)` covers the fold call and lands at +0xf1. No other unwind
bytes are adjusted.

## Registry comparison

[The independent #3921 probe](../RE-012-node115-i3921-pair-a/README.md)
also produces these 262 unlinked bytes and seven call fields. The two
experiments cover one interval. Here the complete placed CIE and FDE,
the oversized allocation test and the single-hint control add evidence.

The proposed source slice in `placed.bin` comes from the compiler object
and the seven bindings above. `reader.bin` retains the unlinked object
body with 234 equal bytes. Registration uses the 262 placed bytes without
a mask. The verifier also checks the compiled unwind digest
`68909f66fce05f60` against the registry reader (64 FDE bytes, 20 LSDA bytes).
The replacement uses the same ID and embeds the original 263-byte entry as
`prior_candidate`. Replay requires exactly one active shard, either the
archived mismatch or this replacement. It checks both source and evidence
pins when the replacement is active.

## Results and limitations

Miss, empty hit, two rows, null allocation, partial unwind and the first
oversized count (2^57, tested directly at reserve) pass. Omitting only the
miss hint retains 262 bytes but leaves 141 placed differences. Every
one-byte destination shift fails, as do independent bit flips in two branches,
the input stride, the CFA offset and the landing pad.

The helper interfaces are modeled. Archived bodies supply independent
comparison evidence, with no claim that the probe links those implementations.
Exact type names, surrounding dispatch and vtables, system unwinder behavior,
integrated layout and whole-ELF identity remain open. No progress gate requested.
Next question is whether the concrete lookup, projection and destructor
can link with this reader in one source build while preserving its call sites.
