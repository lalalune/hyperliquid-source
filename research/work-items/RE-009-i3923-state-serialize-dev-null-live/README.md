# RE-009-i3923-state-serialize-dev-null-live

Clean-room Rust reconstruction and static byte-identity proof for the live ABCI state
serialization closure FDE (`l1/src/abci/state.rs:151:17` / `151:35`) in Linux x86-64 node #115
(GitHub issue #3923).

## Target & Toolchain

- Target ELF: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Target FDE: `0x26a2c80..0x26a326e` (`1,518 B`, `316` instructions, `52` relocations / `208 B`)
- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `opt-level=3`,
  `overflow-checks=true`, `lto="thin"`, `codegen-units=256`, `#![forbid(unsafe_code)]`,
  `tikv-jemallocator = 0.6.0`, `anyhow = 1.0.105`, zero custom LLVM flags, zero relaxations
- Acceptance gate impact: `identity` remains `false` (moves the 41-FDE `l1/src/abci/*.rs`
  diagnostic subset from `24/41` to `25/41`, `+1,518 B` -> `18,012 B`).

## Reconstructed Semantics

`0x26a2c80` is the live-path specialization of the ABCI periodic state save closure (sibling of
the already-matched `0x4e4a960`/`0x4e4ac70` slow-path closures in `l1/src/abci/state.rs:151`,
and immediately adjacent to `0x26a2810` `abci_state_serialize_and_save` in the same CGU):

1. Captures `(&&AbciState, &str)` (`state`, `path`), starts `Instant::now()`, reads `state.height`.
2. Short-circuits on `path == "/dev/null"` (returning `Ok(())` without serialization or disk I/O).
3. Otherwise checks `Path::new(path).extension()` case-insensitively against `"rmp"`:
   - `.rmp`: serializes via named MessagePack (`cfg = 0x0100_0400`) into `Vec::new()`, wrapping
     errors via `ctx_rmp` (`anyhow::Context::with_context` lifetime scope so `RmpErr` shares the
     stack slot with `Result<(), RmpErr>`).
   - Otherwise: serializes via pretty JSON (`indent = "  "`) into `Vec::with_capacity(0x80)`,
     wrapping errors via `ctx_json`.
4. Calls `ensure_parent_dir(path)?`, then returns `atomic_write(&bytes, path)` as the tail
   expression so `bytes` is dropped unconditionally before checking the `Result` (`unwrap()` at
   `l1/src/abci/state.rs:151:35`; `atomic_write` `#[track_caller]` at `151:17`).
5. Computes finite `elapsed = start.elapsed().as_secs_f64()` and logs the structured `WARN`
   record `"serialized abci state"` with `[height: {:?}] @ [elapsed: {:?}]`.

## Match & Negative Controls

- Exact byte comparison (`tools/byte_progress.py`):
  - `length`: `1,518 / 1,518 B` (unique 1-of-135,313 FDE match across `hl-node` #115)
  - `relocations`: `52 / 52` (`208 B`), all 52 bound 1-to-1 in `compiled.json`
  - `raw_equal_bytes`: `1,315 / 1,518`
  - `equal_non_relocation_bytes`: **`1,310 / 1,310` (`100.00%`, `0` differences)**
- Grounded anchors verified:
  - Locations: `0x6437460` (`state.rs:151:17`), `0x6437478` (`state.rs:151:35`), `0x63fe278` (`once.rs:219:20`)
  - `.rodata`: `"rmp"` (`0x4659e5`), `"  "` (`0x5f3cc0`), `"%Y-%m-%dT%H:%M:%S%.3fZ"` (`0x5f41bd`),
    `"serialized abci state"` (`0x5f41ee`), `"called \`Result::unwrap()\` on an \`Err\` value"` (`0x5f431d`)
- Negative & corruption controls:
  - Semantic counterexample (`map_err_inline`): using `.map_err(|e| wrap_rmp_err(&path, e))?`
    directly instead of `ctx_rmp` prevents `RmpErr` stack-slot sharing (`sub rsp, 0x108` vs `0xf8`)
    and compiles to `1,582 B != 1,518 B` (`rejected-extent-mismatch`).
  - Opcode 1-bit flip rejected, relocation omission rejected, and `+1` destination displacement
    mutation rejected.

## Verification Commands

```bash
(cd research/work-items/RE-009-i3923-state-serialize-dev-null-live && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-i3923-state-serialize-dev-null-live/serialize_live.py --verify-only
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_abci_i3923_serialize_dev_null_live_115.py
```
