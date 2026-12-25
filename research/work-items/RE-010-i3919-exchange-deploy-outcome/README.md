# RE-010 node #115: deploy an outcome without a question (three copies)

- Component: exchange; dependencies: none. Issue: #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `03a3d24236`.
- Claim status: bytes, unwind data, constants and call destinations are observations. Type and function names are inferences that come from the harness.
- Static comparison only. Nothing from the node runs, and the harness is never executed (`-Clinker=true`). No gate is requested.

**Result.** Three complete node functions (4,767 bytes) are equal to functions that rustc 1.95.0 emits for the harness in this packet. Lengths are equal, no byte differs outside the relocation fields, and the unwind program and exception table are equal. Every relocation field is bound to one node address.

| Node function | End | Bytes | Raw equal | Fields | Compiled function |
| --- | --- | ---: | ---: | ---: | --- |
| `0x2c60f60` | `0x2c61595` | 1,589 | 1,477 | 29 | `l1::exchange::Exchange<_>::deploy_outcome` |
| `0x55dde10` | `0x55de445` | 1,589 | 1,494 | 29 | `l1::exchange::Exchange<_>::deploy_outcome` |
| `0x55de450` | `0x55dea85` | 1,589 | 1,493 | 29 | `l1::exchange::Exchange<_>::deploy_outcome` |

## Observations (node #115)

- The three copies differ only in call targets: the sides clone (`0x2cac4d0` / `0x5644610` / `0x5644610`), placement (`0x2c5d4b0` / `0x55d7010` / `0x55d8810`) and the drop of the names (`0x2c820c0` / `0x5620ac0` / `0x5620ac0`).
- Callers: the outcome-deploy handler triplet `0x2c59960` / `0x55d1ff0` / `0x55cfe90` (`l1/src/exchange/impl_outcome_deploy.rs:221`, unregistered). Each calls its copy twice (`0x2c59cc6`, `0x2c5a43d`; `0x55d2356`, `0x55d2acd`; `0x55d01f6`, `0x55d096d`), next to two calls of register_outcome (`RE-010-node115-exchange-register-outcome`).
- Arguments: rdi = 112-byte result (tag 0x1a2 = Ok), rsi = exchange state, rdx = user (20 bytes), rcx = action record (names at +0, sides at +0x30, token at +0x60), xmm0 = an f64 that is passed on to placement unchanged.
- Order of the code:
  1. token >= length of the table at state+0xb8: error 0xfa with the token.
  2. The limit checks of register_outcome for one outcome and no question: +0x238 against 999,999, "active outcome limit exceeded", +0x240 against 1,000,000, both spot tables below 99,998 rows.
  3. Unless the user equals the zero constant at `0x7bb1e5`: the parallel count `0x3ddbac0` against +0x278 ("too many active outcomes for deployer", error 0x191).
  4. Rate limit `0x3c0a180` (GOT `0x64e7e30`) with (state+0xd8, user, 1).
  5. Inline clone of name and description (malloc and memcpy, `handle_error` on failure). The name may be at most 100 bytes and the description at most 3,000, else error 0x158 with the length at +0x18. These are the limits of `0x3675dd0`, which is inlined here.
  6. Duplicate check `0x3c0a790` (GOT `0x64e7e58`, registered under risk) with (state+0xd8, &names).
  7. Placement with the names moved and a clone of the two sides. Its result is the function's result.
- Errors from steps 4 to 6 meet in one store block: the result is held in registers and stored once. The 0x158 exit writes the leftover name words into +8..+0x38.

## Inferences (harness `harness/l1`)

- `fn deploy_outcome(&mut self, user: &User, spec: &Spec, px: f64) -> Result<u64>` with `check_token`, `check_limits(.., 1, 0)`, `check_active` and then `let names = self.outcomes.new_names(user, &spec.names)?;` followed by `self.place(user, token, px, names, spec.sides.clone())`.
- The shared error store block comes from `new_names` (rate limit `?`, then `names.clone().limited()?`, then the duplicate check `?`, then `Ok(names)`), a helper that returns `Result<Names>` and is inlined. With the three `?` written directly in `deploy_outcome`, each error is copied to the result on its own (1,302 bytes). `#[inline(always)]` on the helper is a build device: without it, or with `#[inline]`, the helper stays out of line (1,046 and 1,045 bytes).
- `limited` uses the `bounded` / `invalid` form of `RE-010-i3919-exchange-template-guard` (error `TooLong(Excess)` with a 16-byte-aligned `Excess(MaybeUninit<usize>, usize)`). A direct `if len > 100 { return Err(..) }` form changes the block order (1,560 bytes).
- The harness is the one in `RE-010-node115-exchange-register-outcome`, with `deploy_outcome`, `new_names`, `limited`, `check_unique` and the 0x158 variant added. Its dependencies are path patches to vendored copies in `src/*/vendor` (no registry entries in `Cargo.lock`). register_outcome still builds to the bytes registered by that packet in this build.

## Unknowns

- Real names and types; what the f64 is (passed on to placement); the bodies of the stand-ins (`place`, `check_rate`, `check_unique`).
- Whether the real code has a helper like `new_names`. The binary only shows one merged error store.

## Reproduce

    python3 -B research/work-items/RE-010-i3919-exchange-deploy-outcome/verify.py --rebuild --controls
    (cd research/work-items/RE-010-i3919-exchange-deploy-outcome && sha256sum -c MANIFEST.sha256)

`verify.py` is the verifier of `RE-010-node115-exchange-register-outcome`, unchanged. Without flags it replays the stored bodies. [offline.log](offline.log) is the output of the command above.
