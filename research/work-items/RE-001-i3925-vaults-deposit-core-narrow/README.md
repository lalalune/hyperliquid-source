# RE-001 3925: vault deposit core 0x44ae810, narrowed to one instruction (partial, not a match)

Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. Static analysis and
independently built Rust only. No window is registered or changed and no gate is touched: the registered window for
this extent stays the extent-mismatch entry of [RE-001-i3925-p01-deposit-core](../RE-001-i3925-p01-deposit-core/README.md).

## Result

The deposit admission and transfer core `[0x44ae810, 0x44af2e1)` (2,769 B, 606 instructions) is rebuilt as 2,766 B,
605 instructions. 605 of the 606 instructions are equal in sequence (branch/call targets and RIP-relative operands
masked, the measure of the p01 packet); the frame (0xf8), the stack slots and the register assignment agree. The one
difference is the second U2 error exit (leader share below 5 %): node 115 stores the Err tag there itself
(`mov QWORD PTR [rdi],rbx; jmp` to the epilogue), the rebuild jumps into the identical tail of the U45 exit
instead (the two tails are merged). Since the lengths differ, this is still an extent mismatch, not a
near miss or a match. The p01 build it starts from has 2,754 B, 599 instructions and 504 equal in sequence.

`withdraw_check` from the same harness is the control: it still verifies against its window 0x44ab4a0 (2,831 B,
2,552 raw-equal, 2,551 one-bit changes rejected), so none of the changes below disturbs the code that was matched.

## Source forms the steps show to matter

`steps.json` lists the edits, applied cumulatively to the p01 harness; `steps.sh` builds each stage. Measured in
[offline.log](offline.log):

| step | change | B | equal / registers masked |
|---|---|---|---|
| baseline | p01 harness unchanged | 2,754 | 504 / 504 |
| transfer_helper | the debit and its admission check are a function in the base crate (so not MIR-inlined): it takes `&User`, copies the depositor inside, drops the inner U52 error and returns `Err(U45)`; deposit calls it with `?` | 2,766 | 485 / 517 |
| stubs_do_not_capture_vault | `vault_amount`, `negative_exempt`, `share_exempt` read the `User` by value; `add_deposit` writes through the vault and captures only its own user copy | 2,766 | 560 / 598 |
| context_before_call | the `AmountContext` for `add_deposit` is a `let` before the call | 2,766 | 600 / 602 |
| v4_user_first | `DepositOutput::V4(User, f64)`: the address field is declared first (same layout) | 2,766 | 605 / 605 |

Observations behind the steps (MIR and LLVM IR dumps of scratch builds, diagnostics only, not part of the recipe):

- In the p01 build, MIR GVN replaces the `*user` argument of `add_deposit` by the earlier depositor copy and drops
  that copy's storage markers, so the copy gets its own stack slot (frame 0x108). Node 115 shares one slot (rsp+0x30)
  between the child copy of the equity loop, the depositor copy and the `add_deposit` argument. A copy made inside a
  callee that only LLVM inlines keeps its lifetime markers, and the frame becomes 0xf8 with the slots equal.
- Node 115 loads the relationship tag once (`mov r15,[rsi]`), tests it against Child and, after the first
  `vault_amount` call, against Parent (`cmp r15d,0x2`). The rebuild reloaded it after the call while a callee
  captured a pointer into the vault: the vault argument of `deposit` then lacks `captures(none)` and GVN must assume
  the call writes it. With stubs that do not capture it, the load is forwarded as in node 115. This is a property
  of the stubs, read as a constraint on the real callees (they do not retain the vault pointer). Inference.
- A side-effect-free stub for that callee instead changes the withdraw control as well: the real callee has side
  effects (scratch build, not replayed).

## Negative results (scratch builds, not replayed by steps.sh, so no numbers are claimed here)

None of these came closer than the stage it was tried on: from the transfer_helper stage, the helper in the same
crate with an inline hint, the helper taking the User by value, the helper returning Result<u64, L1Err>, a by-value
user parameter of deposit, the relationship read before the call in equity; from the final stage, the p01 leader-check
forms lead_check_returns_early, lead_check_option and leader_ok_or.

## Reproduce

```sh
p=research/work-items/RE-001-i3925-vaults-deposit-core-narrow
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash $p/rebuild.sh "$(mktemp -d)"
bash $p/steps.sh "$(mktemp -d)"
python3 -B $p/compare.py --saved
python3 -m unittest tests/test_vaults_deposit_core_narrow_115.py
```

rebuild.sh builds the final harness, compares it against node 115 and runs the withdraw control; steps.sh builds every
stage from the p01 harness (five full builds). rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks,
ThinLTO, 5 codegen units for the gate crate, tikv-jemallocator 0.6.0, the p01 harness lockfile. `compare.py` reads
objects through the p01 packet's `packet.py`. Callees are stubs that model their calling contract; they are not
reconstructions.

## Next

The last tail (scratch diagnostics on the final harness, not replayed; inference where marked):

- Before branch folding (`-print-before=branch-folder`), the U2b and U45 exits are separate blocks that both end in
  `MOV64mr [rdi], rbx; JMP return`: a common tail of one instruction plus the branch, below the default merge length.
- In the IR block order the return block follows a noreturn `core::option::unwrap_failed` block (the follower-row
  `unwrap()` after `add_deposit`). Because nothing can fall through into the return block, `OptimizeBlock` moves the
  U45 block in front of it; U45 is then the fall-through predecessor and its tail is merged with U2b at any length.
- Inference: in node 115 the block before the return block could fall through (or U45 was not moved), so the two tails
  stayed apart. The fix is a source form that changes where the unwrap panic block sits in the IR order. A base-crate
  helper for the row lookup is not inlined (2,524 B), so it is not that.
- The Location records the node 115 calls pass (decoded from .rela.dyn by locations.py, output in offline.log): the row unwrap is
  `l1/src/vault/mod.rs:401:58`, the leader-share `ratio_pair` call `l1/src/vault/mod.rs:382:34`, the amount conversion
  `l1/src/qtys/mod.rs:847`, the saturating balance updates `l1/src/qtys/mod.rs:833/834` and
  `l1/src/qtys/impl_ntl.rs:26/70`. So the transfer arithmetic sits in quantity-type methods, not in vault/mod.rs.
