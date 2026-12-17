# RE-001-i3925-vaults-subaccount-modify-narrow

Issue 3925 (vaults). Target: node 115 `SubAccountTracker` modify/rename at `0x366b0d0` (FDE 640 B).
Status: **partial, narrows**. No window is registered or credited by this packet; the function is
not matched (rebuilt 139 insns vs target 157, see offline.log).

## Observations (from `narrow.py`, logged in offline.log)

- Target 0x366b0d0 has two `L1Err` tag-344 (0x158) stores: one with payload offsets [0x8] (the value
  stored is the pointer to the action), one with [0x8, 0x18] (the moved name's capacity and length,
  stored right after that name was freed; its pointer word is not stored).
- Elsewhere the same tag shows the same pattern: at 0x23784b1 (a `collect` into
  `Result<Vec<&T>, L1Err>`) the residual gets `[+8] = r13`, the element pointer that the `Ok` arm
  would have carried.
- Target LSDA: get_mut call 0x366b0f8 has landing pad 0x366b329 (drops `Option<String>`, None check);
  validate_name call 0x366b1dc has its own pad 0x366b324 (drops the name, no None check). Two
  distinct pads.
- Rebuild (`harness/`, rustc 1.95.0, `--locked --offline`): both rebuilt 0x158 sites store the same
  payload offsets as the target ([0x8, 0x18] and [0x8]).
- Control (`check_len` takes the error by value instead of a closure): the site-2 stores disappear
  (offsets [] and [0x8]).

## Inference

- Variant 344 (`Invalid input length`) has no fields. The words next to its tag are leftovers: the
  `Result<T, L1Err>` returned by a length gate has `Ok(value)` at +8, and once the gate is inlined, LLVM
  folds phi(value, undef) into value when it copies the error. The earlier harness modelled a
  pointer payload (`NameTooLong(usize)`); that model is replaced.
- The gate lives outside the vaults crate and is generic (modelled by `hl_i3925_b1_base::check_len`,
  error made by a closure). This fits about 170 other 0x158 sites with a pointer at +8, but only the two
  sites in this function and the one at 0x23784b1 were examined.

## Unknowns / remaining differences

- A single landing pad in the rebuild against two in the target; the rebuilt pad folds the
  `Option<String>` drop to `test; jle`.
- The rbx/r14 register roles are swapped across the body (probably follows from the pad structure; untested).
- The real name and signature of the length gate are unknown.

## Files

- `harness/`: a workspace copy of the RE-007 batch-1 harness with `sub_account.rs`, `err.rs` and
  `base/src/lib.rs` changed. MIT.
- `narrow.py`: target facts (default), `--rebuild` and `--control`.
- `offline.log`: raw commands and outputs. `MANIFEST.sha256`.
