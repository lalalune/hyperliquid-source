# RE-001 #3925 p01: vault deposit core 0x44ae810 (EXTENT MISMATCH, not a match)

Superseded (2026-12-23): the extent-mismatch window of this packet is withdrawn ([withdrawn.json](withdrawn.json)). The extent is now registered as a compiled match by [RE-001-i3925-vaults-deposit-core-match](../RE-001-i3925-vaults-deposit-core-match/README.md), built from this harness through [RE-001-i3925-vaults-deposit-core-narrow](../RE-001-i3925-vaults-deposit-core-narrow/README.md). The comparison below is unchanged.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT.
rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 5 codegen units for the gate crate.

The deposit admission and transfer core `[0x44ae810, 0x44af2e1)` (2,769 B, 606 instructions, complete
`.eh_frame` FDE) is rebuilt from source. The result is **2,754 B and 599 instructions, so it is not a match**. It is
registered as an `extent-mismatch` window: it is compared, has no aligned byte metric and no relocation mask. Every
number below is in [offline.log](offline.log).

- 504 of the 606 target instructions are equal in sequence (`eqcount.py`: difflib over Intel syntax with branch
  and call targets and RIP-relative operands masked).
- Both bodies make 24 calls. `callees.py` lists the target's calls and the registry window of each callee.
- Control: the harness is the [withdraw-gate packet](../RE-001-i3925-p01-withdraw-gate/README.md) harness with the
  deposit added. Its `withdraw_check` still reproduces that packet's saved 2,831-byte body (`packet.py --verify`
  of the withdraw packet against this build: 2,552 raw-equal, everything else masked relocation fields).

## Observations (target)

- Arguments: `rdi` result (176 bytes, `Result<DepositOutput, L1Err>`), `rsi` vault, `rdx` depositor address,
  `rcx` amount (signed), `r8` time, `r9b` bypass flag, first stack word: a three-word context (`perps`, two words).
- Checks in order: relationship tag 1 (child vault) and depositor not the leader (+0xa0) -> error tag `0x16`;
  byte vault+0xb5 clear and depositor not the leader -> `0x17`; equity (`vault_amount` 0x44a9430 for the vault
  address +0x8c, plus children for tag 2, checked add reporting through 0x4524e40) below zero and the vault not in the
  set tested by 0x421a3c0 -> `0x9`; unless bypass, the depositor is not the leader, the vault is not a child and not
  in the set tested by 0x421a520: the leader's follower record must exist (else `0x2`), the leader's amount
  `clamp(equity * share) / 1e6` must be at least 1e-7 and the ratio helper 0x14ca350 (called with the Location
  `l1/src/vault/mod.rs:382:34`) must give a valid ratio of at least 0.05 against `(max(equity,0) + amount) / 1e6`
  (else `0x2`).
- Transfer: `available` (0x446bdd0) of the depositor; `u64::try_from(amount).unwrap()`; below the amount: an
  `L1Err` with tag `0x34` is dropped (0x44e0810) and `0x2d` returned. Otherwise debit (0x447db40, GOT), context
  +0x4a8 saturating minus the amount (`l1/src/qtys/impl_ntl.rs:70`), credit of the vault address (0x4472ea0, direct),
  +0x4a8 saturating plus the amount (`l1/src/qtys/mod.rs:834`), then `add_deposit` (0x44ad9e0, not matched yet).
- Afterwards the depositor's follower record is looked up again and unwrapped (`l1/src/vault/mod.rs:401:58`); record
  +0x8 saturating u64 plus the amount (`mod.rs:833`), +0x10 saturating i64 plus the amount (`mod.rs:834`), +0x24 the
  12-byte time. Ok is `DepositOutput` niche word `0x8000000000000004` with `amount / 1e6` at +8 and the vault
  address at +0x10..+0x24. Errors store the `u16` tag at +0x10 and `0x8000000000000019` at +0.

## Reconstruction (inferred; names are not from the binary)

`harness/eq/src/lib.rs` `deposit`, and in `harness/base/src/lib.rs` the stubs `negative_exempt`,
`share_exempt`, `debit`, the batch-7 ratio body as `ratio_pair` (`track_caller`), `DepositOutput` (variants
from RE-001-i3925-vaults-deposit-output-drop, with `V4(f64, User)`), `Perps` with the +0x4a8 word, follower fields
`deposited`/`net` and the vault byte +0xb5. Callees are stubs. The semantic model follows
RE-010-i3925-vaults-deposit-core (its build: 2,763 B, also unmatched). Source forms that the variants show to matter
(`variants.json` / `variants.sh`, outputs in offline.log):

- `equity` is `inline`. Without it, the second caller makes rustc keep it out of line and the withdraw gate
  changes too.
- The context words are two scalar fields, not `[u64; 2]`.
- The child-vault test is computed once into a local.
- The leader-share check is one condition (`if lead < 1e-7 { (0, 0.0) } else { ratio(..) }`), not an early return.

## What differs (not explained)

- Frame 0x108 against 0xf8: the depositor copy passed to `debit` has its own slot in the rebuild. In #115 it shares
  the slot of the child-key copy and of the `add_deposit` argument (rsp+0x30).
- Register assignment: #115 spills the bypass flag and the time pointer at entry, keeps the relationship tag (loaded
  once as a qword) in r15 and the perps pointer in a callee-saved register across the transfer.
- #115 materializes `0x8000000000000019` in rbx before the bypass test. Some error exits store it directly, and the
  Ok exit has its own epilogue. The rebuild shares the epilogues differently.

## Reproduce

```sh
p=research/work-items/RE-001-i3925-p01-deposit-core
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/rebuild.sh "$(mktemp -d)"
python3 -B $p/eqcount.py --saved
python3 -B $p/packet.py --verify
bash $p/variants.sh "$(mktemp -d)"
python3 -m unittest tests/test_p01_deposit_core_115.py
```

No gate is changed. `add_deposit` 0x44ad9e0 stays unmatched (see RE-001-i3925-p01-deposit-shares-narrow2).
