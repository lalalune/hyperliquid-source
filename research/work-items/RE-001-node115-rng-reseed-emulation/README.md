# RE-001: emulate the #115 reseed helper and correct the success-overflow remaining budget

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `ccea7b919ecec0e87a34d9b3d8814a136cdcacaa`
- Claim status: observation (interpreted target bytes with hooked providers);
  correction of the existing Rust model; provider bodies unresolved
- Scope included and excluded: the buffered draw window `0x150139d..0x1501409`
  of the `0x1501360..0x15016f0` FDE, the complete reseed helper FDE
  `0x5bb9850..0x5bb99ad` and the complete seed initializer FDE
  `0x5bb99e0..0x5bb9a51`. Excluded: the entropy provider `0x17718f0`, the
  allocator, CPU-feature detection, the block refill `0x5bba800`, panic
  bodies, TLS access before `0x150139d`, and everything after `0x1501409`.

## Reproduce

From the repository root, with the hydrated pinned artifact, Python 3.12.3,
Capstone 5.0.7 and Rust 1.95.0 (`rustc 1.95.0 (59807616e 2026-04-14)`), on
Linux x86_64:

```sh
python3 -B research/work-items/RE-001-node115-rng-reseed-emulation/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-rng-buffer-selection/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-rng-buffer-selection/Cargo.toml
```

`verify.py` re-derives every vector from the ELF bytes and fails on any
difference from `src/node115-rng-buffer-selection/tests/target_emulation.tsv`
or `verification.json`; `--write` regenerates both after review. It runs in
under a second. The captured node is never executed: `tools/x86_115.py`
interprets the selected instructions, and each provider slot is a hook that
records its arguments. [before.log](before.log) and [after.log](after.log)
hold the raw Rust results.

## Evidence

Coordinates are ELF virtual addresses. `verify.py` checks the exact FDE
extents, a complete Capstone partition of each body (218, 85 and 32
instructions; SHA-256 in `verification.json`), and the
`R_X86_64_RELATIVE` target of every slot used: refill `0x64e0980 ->
0x5bba800`, reseed `0x64e0988 -> 0x5bb9850`, entropy `0x64e22f8 ->
0x17718f0`, allocation `0x64df480 -> 0x6355830`, sized free `0x64df4a0 ->
0x635de30`, allocation failure `0x64df490 -> 0x141e251`, panic `0x64df848 ->
0x1681e40`, CPU cache `0x64dfa60 -> 0x6500098` and detection `0x64dfa68 ->
0x5cadd50`. The fork counter `0x64fff30` is in `.bss`. The helper's
overflow Location `0x64bd710` names
`z_vendor/rand-0.8.5/src/rngs/adapter/reseeding.rs:259:35`; the
initializer's Location `0x64bd758` names
`z_vendor/rand_chacha-0.3.1/src/guts.rs:243:31`. The eight nonce bytes at
`0x459348` are zero. The three VEX moves of `0x5bb99e0`
(`vmovups ymm0, [rsi]`, `vmovups [rdi], ymm0`, `vzeroupper`) are outside the
shared decoder. Their bytes and Capstone text are checked, and a
packet-local subclass executes them.

The emulation covers 127 rows: 7 buffered words, 26 fast refills, 79
reseeds, 13 overflow panics and 2 allocation aborts. These include cursor
0/1/31/62/63/64/65/`u64::MAX` and remaining budgets from `i64::MIN` to
`i64::MAX`. Five fork-counter relations, including the `2^63` sign cases and
both wraparounds, are covered. Base budgets span `i64::MIN..i64::MIN+257`,
-1, 0, 1, 255, 256, 65536 and `i64::MAX`, with entropy success, two failure
statuses and allocation failure. The CPU cache is either uninitialized
(detection returns with or without `0x4000`) or initialized with or without
`0x4000`. Every instruction of the window (23/23) and the helper (85/85)
runs; 21/32 initializer instructions run, because the nonce-length-12 and
panic arms are unreachable with length 8.

Target observations from the traced writes, in order:

| Path | Object writes (offsets from the Rc block) |
| --- | --- |
| buffered word | cursor `+0x110` |
| fast refill | remaining `+0x158`, then refill, then cursor |
| seed success | remaining := base at `0x5bb996d`, key `+0x120` (3x16 bytes), epoch `+0x160` at `0x5bb9990`, remaining := base-256, refill, cursor |
| entropy failure | epoch at `0x5bb98b2`, remaining := base-256, refill, cursor |
| success + overflow | remaining := base, key, epoch, then panic at `0x5bb99a7` |
| failure + overflow | epoch, then panic |
| allocation failure | no object write; slot `0x64df490` receives `(4, 4)` |

The base budget `+0x150`, padding `+0x118` and bytes past `+0x168` are never
written. All 94 entropy requests pass a zeroed 32-byte stack buffer and
length 32. Only EAX is tested: the hook sets the upper RAX bits to
`0x5a5a5a5a`. In the 24 failure rows, slot `0x64df480` receives size 4, the
returned box holds the failure status, and slot `0x64df4a0` receives
`(box, 4, 0)`. All 105 refill calls pass `(+0x120, 6, +0x10)`, and all 13
panics pass Location `0x64bd710`. The AVX and SSE seed arms install identical
48 bytes: seed32, zero `+0x20`, zero `+0x24` and the zero nonce in
`+0x28..+0x30`.

**Correction.** The existing model and the RE-012 packet said overflow
leaves "the previous remaining budget untouched". That holds only after
entropy failure. On success, `0x5bb9969 mov rax,[r14+0x30]` and
`0x5bb996d mov [r14+0x38],rax` store the base budget before the checked
`add rax,-0x100; jno` at `0x5bb9994`. The rand 0.8.5 source agrees:
`reseed()` sets `bytes_until_reseed = threshold`. The RE-012 packet, its
frozen oracle and its baseline copy are unchanged as original evidence. The
live crate now stores `remaining = base_budget` before installing a seed.
Inference from the public rand 0.8.5 source, not checked against the target
constructor here: `ReseedingRng::new` maps the threshold into
`1..=i64::MAX`. If so, the overflow arm is reachable only from the model's
wider `State` domain.

## Implementation and comparison

`src/node115-rng-buffer-selection/tests/target_emulation.rs` replays every
row through `begin`, `EntropyRequest::resume` and `RefillRequest::complete`.
It compares kind, word, cursor, remaining, base, epoch, key, buffer and the
state at the refill boundary. Allocation-abort rows check that the dropped
request left the state unchanged. Before the fix the test reports 7
mismatches, all on `remaining` in seed-success overflow rows
([before.log](before.log)). After the fix both tests pass in debug and
release, the two existing fallback tests still pass, and Clippy with denied
warnings and rustfmt are clean ([after.log](after.log)). A second test
rejects five single-column corruptions of a target row.

Target-byte controls (`verification.json`) rerun all rows on patched bytes.
Eight mutations are detected: skipping the `0x5bb996d` store (7 rows, the old
model's behavior), skipping the failure epoch store (24), loading remaining
instead of base (67), inverting the fork sign test (43), `jl` for `jle` (7),
a 255-byte fast budget (26), a 63-word cursor limit (2) and a nonzero AVX
tail word (4). Swapping the two CPU-arm branches changes no row, which is
the expected equivalence of the AVX and SSE seed installs.

## Results and limitations

127/127 rows match the corrected model; 7/127 matched only after the
correction. No byte window, component gate or progress record changes. The
provider bodies are hooks, so entropy quality, detection correctness, refill
cryptography, allocation and panic bodies remain unestablished here. The
emulation starts after the TLS lookup and reference increment and stops
before the word is used. Fixture seeds, buffers and refill words are
boundary data, not RNG output.

Next question: interpret the selected refill fallback `0x5bba86e..` of
`0x5bba800` the same way. Compare its output with
`node115_rng_refill::refill` and `complete_four_block_fallback`, which
currently rest on a manual dataflow derivation. Then repeat for the SSSE3
`0x5bba120` and SSE4.1 `0x5bb9a60` arms to retire the
"fallback was selected" premise for those dispatch outcomes.
