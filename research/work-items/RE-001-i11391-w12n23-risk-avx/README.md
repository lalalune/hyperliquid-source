# RE-001 #11391 / #3929: risk AVX discriminator with unmatched compaction holdout

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: coordinator snapshot `28db14324`, branch `codex/next-twelve-23`.
Only this new packet changes. No registry, shared Rust, progress or gate changes.
New MIT Rust uses the installed Rust standard library under its existing terms.

## Bounded result

The two instructions at `0x44812b0..0x44812bd` convert an i64 from RSI and
multiply by f64 at RDI+0x4e0. A tiny independent Rust calibration reproduces
these 13 bytes with `-C target-feature=-avx`; `+avx` does not. This is a
**prefix comparison**, not a comparison of the enclosing 196-byte function.
Its clamp and panic path are excluded. The original target has SSE encodings;
the AVX candidate uses VEX encodings. No operand normalization is used.

The held-out configuration check uses the unregistered complete FDE
`0x3d9a120..0x3d9a219` (249 bytes), called by margin-table map builder
`0x3cc5bd0`. It has no calls or external operands. It compares 8-byte keys
in 40-byte rows, swaps later equal-key payloads into the retained row, moves
unequal rows into a compacted prefix, and updates Vec length at +16.
Capacity and pointer at +0/+8 stay unchanged. Only consecutive equal keys
coalesce. Bytes +8..+40 are opaque here; private types and economic meaning
are not reconstructed.

| Build (same Rust and all other flags) | Complete candidate | Full raw match | Calibration prefix | Holdout VEX instructions |
|---|---:|---|---|---:|
| AVX disabled | 221 bytes | No, extent differs | Equal | 0 |
| AVX enabled | 186 bytes | No, extent differs | Unequal | 11 |

The target holdout uses legacy SSE loads/stores. AVX enablement is incompatible
with these two observed instruction families for this source/compiler/recipe.
This is a **local conditional discriminator**, not proof of original crate-wide
flags: per-function target features, crate boundaries and original build graph
are unknown. The holdout's full-byte test fails under both variants. No complete
function identity, unique coverage, numerical completion credit or gate is claimed.

## Selection, ownership and evidence

`focused-inputs.json` preserves only the selected inventory row. The current
root registry and every JSON shard were checked for overlap. No registered
comparison covered the holdout. Existing
`RE-007-node115-margin-table-snapshot-load` already maps the behavior and
`src/clearinghouse/src/margin_table_snapshot.rs` cites it; neither constitutes
this controlled paired comparison. Their existing semantic finding is not
claimed as new. `RE-008-node115-consensus-identity-batch-25` lists the address
as unidentified. Prior worker frame-pointer work at 0x447ebf0 is not repeated.
Reserved 0x3eca790 and margin_tiers.rs are not used.

The risk attribution rests on the map-builder call edge and the existing
margin-table load evidence, rather than proximity alone. Replay validates the
complete FDE boundaries and direct builder-to-helper call against the full
artifact digest. `observations.json` contains the target body, focused call
instructions, exact compiler flags, complete unmodified candidate bodies,
lengths, hashes and tool identities. All addresses are original ELF VAs.
Disassembly is complete for the helper. No target execution or emulation occurs.

The AVX pair was chosen from the calibration before implementing the holdout.
The holdout is held out from **flag selection**, not a blind source recovery:
its source was explored against its disassembly. Early opaque array/tuple
payloads and individual-field swaps all yielded 221-byte default candidates;
a typed Option/u8 hypothesis also yielded 221 bytes and was discarded.
Diagnostic opt-level 2 yielded 237 bytes; disabling SLP yielded 249 bytes but
with different branch/block order; panic=abort yielded 221 bytes. Requesting
16 codegen units with single-object `-o` was reset by rustc to one, so that
attempt supplies no CGU evidence. These diagnostics did not match the target
and did not change the chosen AVX pair. Only the final opaque layout is claimed.

## Replay and controls

From repository root, no required arguments and no network:

```sh
python3 -B research/work-items/RE-001-i11391-w12n23-risk-avx/replay.py
(cd research/work-items/RE-001-i11391-w12n23-risk-avx && sha256sum -c MANIFEST.sha256)
```

Requires installed rustc 1.95.0, Python, pyelftools and Capstone. Replay pins the
full target digest before parsing, verifies FDEs/call edges, compiles each
variant twice and compares complete symbol bytes. It creates and removes
private temporary build files inside the packet. It never writes observations.
There are no external crates, Cargo graph, linker binding masks or relocations
in the reconstructed helper. This is an object-code experiment, not an LTO or
linked-ELF experiment. No source dependencies outside this packet are required.

Only newly compiled, baseline Rust tests are executed (AVX objects are not).
Three tests cover 3,280 exhaustive ternary-key sequences through length seven,
96 length/run-pattern boundary cases through 1,024 rows, every bit of the
64-bit key, distinct payload identities, empty/singleton/all-equal inputs,
nonadjacent repeated keys, pointer/capacity preservation and conversion edges.
The independent oracle selects final run indices without deduplication/swaps.
A separately compiled wrong keep-first implementation fails that oracle.
2,096 one-bit mutations of the target body and calibration prefix fail strict
byte/hash integrity checks. Those are evidence-corruption controls, not claims
of executing corrupted target code or validating malformed Rust allocations.

## Limitations and next step

Valid Vec allocation/layout is a precondition. Padding, invalid Rust values,
allocator behavior, upstream sorting, map construction, unwind integration,
helper callers and whole-ELF equivalence remain outside this packet. Rust tests
validate the modeled instruction semantics; they are not target runtime tests.
The meaningful new result is the reproducible AVX discriminator plus complete
retained mismatches, not a recovered full function. Next question: recover the
source/build distinction behind the target's scalar subsequent-swap loop and
its opposite branch layout without relaxing comparisons.

## Validation recorded in this checkout

`make doctor verify` passed before implementation. `make reproduce` passed
(`reproduce.log`). Root replay passed, and both `short-replay.log` and
`longer-isolated-absolute-path-replay.log` record passing replay from different
absolute isolated roots. Each copied only this packet's replay, Rust source,
tests and observations plus the authenticated target at its normal relative
path; no shared source, historical Git object or registry was available.
Temporary copies were removed after success. Reproduce this path check by
copying those four packet files into two fresh roots under
`research/work-items/<packet>/`, copying `artifacts/node/115/hl-node` into each
root, and invoking that root's `python3 -B research/work-items/<packet>/replay.py`.

Full repository tests and catalogue regeneration were not run: no shared
implementation, tooling or generated catalogue changed. The current checkout
also contains an unrelated untracked prior-worker packet; it is excluded and
untouched. Only this packet is staged and committed.

Final `make doctor verify` also passed (`checks.log`): authenticated artifacts,
39 imported files, and the existing evidence manifests verified. The new
manifest is checked separately after recording these logs. `git diff --cached
--check` is required before the packet-only commit.
