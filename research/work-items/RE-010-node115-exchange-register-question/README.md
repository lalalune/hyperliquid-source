# RE-010 Node #115 `Exchange::register_question` (2 x 673 B)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component:** `exchange` (GitHub Issue `#3919`, work queue `RE-010`)
- **Exact `.eh_frame` FDEs matched (2 copies, `1,346 B` total):**
  - `0x55d6ab0..0x55d6d51` (`673 B`, `645 / 645` non-relocation bytes equal, 7 bound relocations, `publish_vec` = `0x593cad0`)
  - `0x55d6d60..0x55d7001` (`673 B`, `645 / 645` non-relocation bytes equal, 7 bound relocations, `publish_vec` = `0x593be40`)

## Observed `#115` Semantics

Both generic instantiations validate a 48-byte `RegisterQuestionReq` against `&ex.outcome_tracker` (`[rsi+0xd8]`) and `&ex.spot_meta` (`[rsi+0x80]`) via GOT call `0x64e7df8 -> 0x3c08a60` (`.rodata` errors: `"invalid question"`, `"invalid fallback outcome"`, `"active question limit exceeded"`, `"question limit exceeded"`), propagate `Error` (112 B, `Ok` tag `0x1a2`), apply the 120-byte `PreparedQuestion` to `&mut ex.outcome_tracker` via GOT call `0x64e7e00 -> 0x3c07ba0` returning `AppliedQuestion { question_id, payload }` (112 B), allocate an empty `Vec<StoredEvent>`, append the `LedgerEvent` (`kind = 0`, `LedgerDelta::Outcome(OutcomeUpdate::RegisterQuestion(payload, question_id))`) via `0x5b6ddf0`, publish the event vector via `0x593cad0` / `0x593be40` with unwind cleanup (`0x56265a0`, `_Unwind_Resume` `0x63f0a50`, `panic_in_cleanup` `0x64df4c0 -> 0x1680cab`), and return `Ok(question_id)`.

## Verification

- Rebuilt deterministically twice with `rustc 1.95.0` (`--offline --locked`, zero `crates.io` dependencies) via `python3 research/work-items/RE-010-node115-exchange-register-question/verify.py`.
- Exhaustive negative corruption controls per copy: `645` single-byte instruction mismatches, `28` linked operand corruptions, `3` GOT slot value corruptions, and `7` source symbol corruptions all rejected.
