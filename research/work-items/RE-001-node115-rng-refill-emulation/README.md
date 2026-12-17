# RE-001: run all five #115 refill dispatch arms against the Rust refill

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `1733d82ac45b69a8231eeb19d0b8f29f264f0a55`
- Claim status: observation (interpreted target bytes); vector evidence of
  arm equivalence, not a proof; CPU detection is a hook
- Scope included and excluded: the refill entry FDE `0x5bba800..0x5bbb030`
  (CPU dispatch, in-function fallback and four detection blocks) and the
  complete tail-called arm FDEs `0x5bba120..0x5bba7fe`,
  `0x5bb9a60..0x5bba11a`, `0x5bbb030..0x5bbb62a` and
  `0x5bbb630..0x5bbb994`. Excluded: the detection body `0x5cadd50`, host CPU
  behavior, entropy, reseeding and callers (see
  [RE-001-node115-rng-reseed-emulation](../RE-001-node115-rng-reseed-emulation/README.md)).

## Reproduce

From the repository root, with the hydrated pinned artifact, Python 3.12.3,
Capstone 5.0.7 and Rust 1.95.0, on Linux x86_64:

```sh
python3 -B research/work-items/RE-001-node115-rng-refill-emulation/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-rng-refill/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-rng-buffer-selection/Cargo.toml
```

`verify.py` takes about 13 s. It re-derives
`src/node115-rng-refill/tests/target_emulation.tsv` and `verification.json`
and fails on any difference; `--write` regenerates both after review.
The captured node is never executed. `tools/x86_115.py` interprets the
bytes. Its decoder rejects 726 of the 1,571 instructions: legacy `paddd`,
`psrld`, `pslldq`, `pshufhw`, `shufps`, `pshufb`, `pinsrd`, and every VEX
form including `vinserti128`, `vextracti128` and `vzeroupper`. Capstone
decodes those, and a packet-local executor with a 256-bit register file runs
them. VEX.128 results zero bits 255:128; legacy results preserve them.
[after.log](after.log) holds the raw Rust results.

## Evidence

Coordinates are ELF virtual addresses. `verify.py` checks the five exact FDE
extents and body SHA-256 values, a complete Capstone partition of each
body, the `R_X86_64_RELATIVE` slots `0x64e0980 -> 0x5bba800`,
`0x64dfa60 -> 0x6500098` (feature word) and `0x64dfa68 -> 0x5cadd50`
(detection), and `expand 32-byte k` at `0x4519c0`.

The entry tests the feature word in a fixed order. Bit 15 (`test ax,ax; js`)
tail-calls `0x5bbb630`. Mask `0x4000` tail-calls `0x5bbb030`, mask `0x400`
tail-calls `0x5bb9a60`, and mask `0x200` tail-calls `0x5bba120`. Otherwise the
fallback runs at `0x5bba86e`. A zero word calls detection before each test.

Each arm was run in three modes: an initialized word, detection that stores
the word, and detection that does not store it. The last mode executes all
four detection blocks. Each arm ran 96 times per mode, and every run executed
exactly the intended arm.

The 24 inputs include all-zero and all-ones keys and pseudo-random
key/nonce words. Counters are 0, 1, 2, `2^32-2`, `2^32-1`, `2^32`,
`2^32+3`, `2^63` and `2^64-5..2^64-1`; 11 of these 13 appear twice with
different keys. Inputs were run with
0, 1, 6 and 10 double rounds. All 1,440 runs equal an independent Python
ChaCha reference: four 16-word blocks with constants, 8 key words, a 64-bit
little-endian counter `+j` and 2 nonce words, then feed-forward. With zero
rounds the result is therefore the doubled input.

Every run leaves the 8 key words unchanged, advances the counter by 4 with
wraparound, and preserves the two nonce words. Guard bytes past the 48-byte
state and the 256-byte output stay untouched. Every instruction of every
FDE executed: fallback 433/433, `0x200` 340/340, `0x400` 324/324, `0x4000`
301/301 and bit 15 173/173.

Outside the dispatcher, each arm body has exactly two conditional branches,
judged by the nearest preceding general-register flag writer in address
order: a `je` after `test esi, esi` (the zero-round path) and a `jne` after
`dec esi` (the round loop). These are `0x5bba918`/`0x5bbadf7`,
`0x5bba1e2`/`0x5bba693`, `0x5bb9ada`/`0x5bb9fa0`, `0x5bbb084`/`0x5bbb4ad` and
`0x5bbb698`/`0x5bbb85f`. No branch depends on key, counter or output data.

## Implementation and comparison

The six-double-round rows from the fallback arm are frozen in
`src/node115-rng-refill/tests/target_emulation.tsv`. The other four arms
produce identical rows. `node115-rng-refill`'s new
`tests/target_emulation.rs` checks `refill` against all 24 rows, including
words, advanced tail and unchanged key. It also rejects seven single-digit
corruptions of key, tail, output and advanced-tail columns.
`node115-rng-buffer-selection`'s new `tests/target_refill.rs` drives
`begin` -> `RefillRequest::complete_four_block_fallback` on the same rows. It
checks word zero, the full buffer, the 48-byte state projection, cursor 1 and
the 256-byte budget debit. All pass in debug and release; Clippy with denied
warnings and rustfmt are clean ([after.log](after.log)). The pinned
`node115-rng-refill` sources and README listed by RE-001-node115-rng-refill-rust
are unchanged. That packet's verifier still passes.

The earlier refill contract was a manual static dataflow derivation of the
fallback only. Its composition required callers to establish that dispatch
selected the fallback. These rows are the first target-execution vectors for
the refill and cover all five arms. The `complete_four_block_fallback`
documentation now cites this evidence.

Nine code-byte controls rerun the six-round rows. Changing the first 12-bit
rotate to 13 alters exactly one arm's 72 rows. The patched immediates are
fallback `0x5bba9fb`, `0x200` `0x5bba520`, `0x400` `0x5bb9e41`, `0x4000`
`0x5bbb126` and bit 15 `0x5bbb70c`. A counter step of 5 in the fallback
(`0x5bbae66`), `0x200` (`0x5bba700`) and `0x400` (`0x5bba03e`) arms also
alters exactly that arm's rows. Turning `jne` into `jno` at `0x5bba868` routes
the fallback feature word to the `0x200` arm. That control changes the
dispatch but no row.

## Results and limitations

24/24 Rust rows and 1,440/1,440 arm runs match. Arm equivalence is shown on
these vectors with full instruction coverage and no data branch; it is not a
symbolic proof. The detection body, the real feature-word contents on any
host, timing and side channels are not established. No byte window, gate or
progress record changes.

Next question: the entropy provider `0x17718f0` (`getrandom` per the RE-002
census). Map its status values and the bytes it fills for the reseed
helper's 32-byte request. Its syscall and file paths need hooks. Together with
this packet and the reseed emulation, that would close the begin -> reseed ->
refill chain except for the OS boundary.
