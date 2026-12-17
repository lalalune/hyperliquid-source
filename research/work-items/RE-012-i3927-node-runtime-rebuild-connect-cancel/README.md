# RE-012 #3927: full connect cancellation effect recovery

Component: node-runtime. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `15837a707dbc509b17204705ca7ae8df55d13240`.
Independent MIT Rust: `src/node115-peer-queue/cancel_connect.rs`, exported by
its existing crate. No dependencies, registry entries or gates changed.

## Question and overlap

Close the opaque Connect effect of the previous cancellation dispatcher,
including every local cleanup landing path. The earlier peer-response-queue
pending-connect packet models normal returns only and explicitly excludes an
unwind model. The new helper handles both saved-error variants, raw and
registered descriptors, single unwinds and termination on a second unwind.
It complements that typed path; it does not replace it with raw storage.

Initial main inspection: `42a0081a4573d2d320bd493baf903daecf3cabcb`, using
`git show`, `git ls-tree` and focused `git grep`. No implementation or registered
byte window for 0x2caaf60 was found. The seed catalogue explicitly contains no
inferred address seeds. Existing timer and stream cleanup comparisons were
excluded from this increment. The crate is assigned to node-runtime in
research/components.json; transport/shared crates were not changed.

## Observations

ELF virtual addresses; text file offsets are VA minus 0x1000. Full FDE
`[0x2caaf60,0x2cab071)` is 273 bytes. `instructions.txt` retains all 73 decoded
instructions with original bytes. `results.json` records the FDE, LSDA rows,
body/helper hashes, call bindings, checks, mutation witnesses and tool versions.
Static analysis is complete for this range only.

* The parent at 0x2ca40ba adjusts its argument by 0x188 and tail-calls at
  0x2ca40cb. Byte +0xe8 must equal 3; other values do nothing.
* Stage byte +0x60 selects 3 or 4. Other stages do nothing. Stage 3 compares
  **only the low 16 bits** at +0x68 to 3, then optionally calls 0x2c96c90
  with object+0x70. Byte +0x62 clears on normal return or helper unwind;
  byte +0x61 remains untouched.
* Stage 4 uses bytes +0xc0 and +0xbc. At +0xc0 == 3, kind 0 calls imported
  `close` with the raw dword at +0xb8, including the all-ones pattern.
  Kind 3 calls 0x26ead80 with object+0x90, then **re-reads** the dword at
  +0xa8. Only 0xffffffff suppresses close. It then calls 0x2c9f690 with
  object+0x90. Other kinds, or inactive +0xc0, skip that socket cleanup.
* The re-read and close guard also occur when 0x26ead80 unwinds. Thus a helper
  that takes the descriptor by replacing it with -1 suppresses a second close
  on either path. The callee's actual mutation is not assumed by this model;
  tests script unchanged, replaced-with--1 and replaced-with-42 outcomes.
* Stage 4 tests the **whole qword** at +0x68 for zero and calls 0x2c96c90
  with object+0x68 when nonzero. Finally it clears +0x61 and +0x62.
* LSDA maps first unwinds to the outstanding cleanup. A second unwind while
  releasing registration or the saved error calls termination through GOT
  0x64df4c0 -> 0x1680cab, before those trailing flag clears. Otherwise
  `_Unwind_Resume` at PLT 0x63f0a50 receives the original token.
* Close uses GOT 0x64dfe78 with an actual R_X86_64_GLOB_DAT relocation naming
  `close`; it is not a guessed internal relative target. Close has no cleanup
  edge here and is required to be non-unwinding in the reconstruction.

Descriptor, registration and saved-error names are inferred from callers,
arguments and the imported symbol. Original Rust enum types and validity of
noncanonical tag combinations remain unknown.

## Implementation and offline validation

The Rust State::cancel projection preserves raw predicates, flag writes,
helper order, descriptor re-reads and original unwind tokens. Helpers are
explicit effects. Only Deregister may mutate registered_descriptor; helpers
remain opaque and all descriptors are synthetic integers. Abort is an outcome,
not process termination. No captured code, socket or OS close is executed.

`replay.py` authenticates the entire ELF, derives its FDE/LSDA and interprets
actual instructions using byte-addressed synthetic memory. It checks helper
argument addresses, resolves close/termination relocations and validates the
parent xref. Stack saves are abstracted because their restored values are not
observed at return; this does not test the native unwind ABI. The probe compiles
the actual authored crate module at opt-level 0 and 3 with rustc 1.95.0
(59807616e 2026-04-14); Capstone 5.0.7 decodes the target.

Each profile checks 104,704 cases, including all 256 values independently in
four tags, saved-error width boundaries, descriptor -1/0/1/i32 extrema,
helper descriptor mutation, every combination of injected helper faults, and
inactive branches. Both profiles agree with the interpreter on full effect
traces, descriptor state, both ownership flags and unwind/termination outcome.
All 73 instructions and 22 conditional edges are reached. Corruption controls
change predicates, flag writes, operand width, descriptor reads and LSDA pads;
whole-ELF digest corruption and body truncation are also rejected.

This is a full local effect recovery under declared helper contracts, not a
native layout reconstruction or byte comparison. No normalization masks,
matched-byte claim, full-component identity or gate credit is requested.

## Replay and results

From the repository root, Linux x86-64, installed offline tools:

```sh
python3 -B research/work-items/RE-012-i3927-node-runtime-rebuild-connect-cancel/replay.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-peer-queue/Cargo.toml
rustfmt --edition 2021 --check src/node115-peer-queue/cancel_connect.rs research/work-items/RE-012-i3927-node-runtime-rebuild-connect-cancel/probe.rs
git diff --check
```

No-argument replay writes only ignored `work/re012-worker12/connect-cancel/`
outputs and compares them to the committed records. `--record` is the explicit
maintainer mode for refreshing this packet's results; it is not used by replay.
Compilation runs serially. The crate test command uses at most two jobs.
`MANIFEST.sha256` paths are relative to this packet directory.

`make doctor verify > work/re012-doctor-verify.log 2>&1` passed before edits:
authenticated target/signatures, 39 imports and 9,656 prior packet manifests.
The existing crate's 33 tests pass. Exact focused check results are retained in
verification.txt. Baseline and final full suite/catalogue remain the coordinator's
responsibility. No inventory or literal analysis changed; make reproduce is
not applicable. Doctor's exact-rebuild readiness remains false.

Pre-commit `git fetch origin main` succeeded at
`432bf79d6` (full ID retained in verification.txt). Git reported an upstream
forced update of origin/main; this worker did not force, merge, rebase, reset,
switch or push. Focused main-tree searches still found only prior normal-return
and parent-dispatch packets for this helper, no Rust implementation overlap.

## Remaining gaps

Opaque helper internals, native memory validity/ownership, concurrent behavior,
allocator behavior, native unwind ABI, linked placement and compiled-byte
identity are unproved here. The raw input domain tests conditional semantics;
it does not assert arbitrary raw states are valid Rust objects. The next
question is composing this cleanup with the typed Connecting state and proving
native call/layout agreement, including the deregistration helper's actual
mutation contract. This packet changes no full-scope acceptance gate.
