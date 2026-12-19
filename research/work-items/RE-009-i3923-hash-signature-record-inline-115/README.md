# RE-009 #3923: the inline hash-signature record bodies 0x5afa7f0 / 0x5afadd0

Question: issue #3923 lists `0x5afa7f0` and `0x5afadd0` (1,491 B each, `abci` Location
`l1/src/abci/hash_signature_tracker.rs`) as uncompared. `RE-017-hash-signature-record-115`
reconstructs the record path for the outlined copies `0x27606d0` / `0x2760bc0` and explicitly
excludes these two. What do they do, and do they agree with that reconstruction and with the Rust
model in `src/action-dispatch/src/digest_vote.rs`?

- Component ID: `abci` (task RE-009, issue #3923).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by the script
  before anything else).
- Source commit: origin/main `3f9ccd1d96`. Imports only the merged
  `tools/hash_signature_record_115.py` (RE-017) and its evaluator `tools/decimal_scaled_u64.py`.
- Claim status: control flow, stores, constants, callee order and callee arguments are
  observations from executing the instruction bytes in the offline evaluator (the binary is never
  run). Names ("watermark", "pending insert", "prune", "seal") are inferences carried over from
  RE-017 and `RE-001-node115-tracker-watermark-cutoff`. Callee bodies are unresolved.
- Scope included: complete FDEs `[0x5afa7f0,0x5afadc3)` and `[0x5afadd0,0x5afb3a3)` (306
  instructions each), all normal-return paths; the outlined step bodies `0x27605d0` and
  `0x27604d0` run on their own. Scope excluded: callee bodies (`0x57c9430`/`0x57c96c0`,
  `0x537b870`/`0x537aa60`, `0x4dbe1e0`, `0x5376540`/`0x5376f80`, drops), landing pads (reached
  only by unwinding), byte identity. No byte windows are added and no gate changes.

## Reproduce

From the repository root, Python 3.12, standard library only:

```sh
python3 -B research/work-items/RE-009-i3923-hash-signature-record-inline-115/verify.py
(cd research/work-items/RE-009-i3923-hash-signature-record-inline-115 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/action-dispatch/Cargo.toml --lib digest_vote
```

`verify.py` regenerates `summary.json`, `tail_cases.tsv`, `mutants.tsv` and `calls.tsv` in memory
and exits 0 only if they equal the committed files, there are 0 mismatches, no reached mutant
survives and every negative control is caught (`--write` rewrites them). It takes about 35 s.
`verify.log` is the raw output of the run; `model-tests.log` is the raw output of the Rust test
and its three model mutants.

## Evidence

Coordinates are virtual addresses (`.text` VA − file offset = `0x1000`).

1. **Same record path as RE-017, with the step inlined.** Each inline body runs on the 2,763
   cases of `hash_signature_record_115.cases()` plus 864 step cases (3,627 per body). Its result
   word (`0x1a2` / `0x95`), result flag at `out+2`, tracker bytes `+0x80..+0xb2` and ordered callee
   log equal `record()` of RE-017 with the step row expanded by `tail()`: 0 mismatches on both
   bodies, 289 of 306 instructions reached (the rest are the two landing pads).
2. **Binary-to-binary.** Running the outlined copy (`0x27606d0` for `0x5afa7f0`, `0x2760bc0` for
   `0x5afadd0`) with its step call stubbed and then expanding that one row with `tail()` gives
   the inline body's result exactly, for all 3,627 cases (0 mismatches each). The only mapping is
   the copy's own Location records (`0x643b2f0`/`0x643b308` → `0x64bc860`/`0x64bc878`).
3. **The outlined step bodies equal `tail()`.** `0x27605d0` (prune callee `0x28ac490`) and
   `0x27604d0` (prune callee `0x28aced0`), run alone with `(tracker, height, &slot, ctx)`, match
   `tail()` on all 864 step cases (0 mismatches each). This agrees with the static description in
   `RE-001-node115-tracker-watermark-cutoff`.
4. **What the inlined step does** (`0x5afac3d..0x5afacfd` in `0x5afa7f0`, executed):
   - `tracker+0x80 = max_u64(tracker+0x80, height)` (`cmp r15, rax; cmova`).
   - If the dword at `0x64f01d8` is non-zero, calls the Once slot `0x64df9f0` with
     `(0x64f01d8, 1, &closure→&0x64f01c0, 0x63fe250, 0x63fe278)`.
   - Calls `0x4dbe1e0(_, tracker+0x60, height, ctx+0x60, Location 174:42 0x64bc830)`.
   - If `height == [ctx+0x10]`, stores **word** 1 at `tracker+0x90`: sealed = 1 and the optional
     digest tag at `+0x91` = 0 (the 32 bytes at `+0x92` stay).
   - Calls the prune `0x5376540` (`0x5376f80` in `0x5afadd0`) with
     `(out, tracker, height.saturating_sub(50_000), &vset+0x30, 0, Location 184:22 0x64bc848)` and
     frees the returned `Vec<u64>` through the dealloc slot (`ptr, cap*8, 0`).
5. **The two inline bodies are one source body.** Same length (306 instructions), and they differ
   only in 9 rel32 call displacements (3 of them to different callees: prior, insert, prune), 20 RIP displacements and the report-code immediate (10 in
   `0x5afa7f0`, 11 in `0x5afadd0`). Both load the same four Location records
   (lines 107:28, 123:32, 174:42, 184:22 at `0x64bc860`, `0x64bc878`, `0x64bc830`, `0x64bc848`).
   Direct callees per body are in `summary.json` and `calls.tsv`.
6. **Callers** (rel32 census over `.text`, not in `verify.py`): `0x5afa7f0` is called from
   `0x58626e3` and `0x58628f3` (FDEs `0x5862560`, `0x5862770`); `0x5afadd0` from `0x5869583` and
   `0x5869793` (FDEs `0x5869400`, `0x5869610`). The outlined copies have one caller each
   (`0x283ae93`, `0x294ff53`).

Controls:
- Mutation: every conditional jump of both inline bodies is flipped (38 sites). 36 are killed by
  the sampled cases (1,961 per body), 0 survive, 2 are unreached (`0x5afad8c` / `0x5afb36c`,
  both in a landing pad).
- Negative controls: 13 deliberately wrong reconstructions are each caught (`summary.json`
  `negative_controls`), including the step-specific `signed_max` (242 cases),
  `wrapping_cutoff` (1,657), `seal_keeps_option` (1,175), `seal_on_watermark` (869),
  `prune_first` (2,235), `once_ignored` (432) and `pruned_leak` (432), plus the six RE-017
  record-path variants.

## Implementation and comparison

`src/action-dispatch/src/digest_vote.rs` already models this step in `Tracker::record`
(unsigned max watermark, `Boundary { sealed: true, digest: None }` when the selected height is
the context height, saturating cutoff). This packet adds the test
`selection_step_matches_115_record_bodies` with vectors from the cases above: watermark
`0x8000_0000_0000_0005` stays above height 50,001 (unsigned), the seal clears a pre-set digest,
cutoff 1 removes height 0 but keeps height 1, height 7 saturates to cutoff 0, and a boundary
equal to the running maximum (100) rather than the selected height (7) does not seal. The test
passes on the model and fails on each of three model mutants (signed max, wrapping cutoff, seal
keeping the digest); see `model-tests.log` (rustc 1.95.0). No model code changed: the model
already agrees with #115 on these points.

`src/node115-abci/src/hash_signature_tracker.rs` models only the seal byte (`seal_marker`) and
not the optional digest at `+0x91`; this packet does not change it.

## Results and limitations

- 0x5afa7f0 and 0x5afadd0: behaviour of all normal-return paths is now executed and matched
  (3,627 cases each, 0 mismatches), and tied to the outlined RE-017 copies byte-for-behaviour.
- Not established: byte identity (no rebuilt object, no registry window), callee bodies, what the
  Once at `0x64f01d8` initialises, the meaning of the `0` fifth argument to the prune.
- No progress gate is requested; `identity` stays false.
- Next question: rebuild one of the four record bodies from source so that it matches #115 outside
  relocations. The inline pair is the better target because its only callees are the shared
  insert/prune helpers and the step is already pinned here.
