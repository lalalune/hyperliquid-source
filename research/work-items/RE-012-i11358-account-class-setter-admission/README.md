# RE-012-i11358-account-class-setter-admission: what #115's account class setter checks before it writes

- Component ID: RE-012 `hl-node` integrated node ([#11358](https://github.com/lalalune/hyperliquid-source/issues/11358)), action execution.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` `e8eb0250c1`. No reference source for the node.
- Claim status: observation for the interpreted outcomes in `observations.txt` and `vectors.tsv`; inference where labelled.
- Scope included: `0x2c767d0` (FDE `0x2c767d0..0x2c774c0`, 3,312 bytes), from its entry up to a reply word or the first
  instruction of a class transition; the five actions that call it, executed in `hl-node` up to that point.
- Scope excluded: the two transition paths (`0x2c76d9e`, `0x2c771ac`), which may move balances and write the class; the
  callees `0x24cd450`, `0x238aaf0`, `0x420e470`, `0x2a8a770`; every byte window and progress gate.

## Question

`hl-node` refused a whole block that held `userDexAbstraction`, `userPortfolioMargin`, `userSetAbstraction`,
`agentEnableDexAbstraction` or `agentSetAbstraction` (action indices 73, 76, 77, 72, 78). All five pass the account, the
caller, a mode and a flag to `0x2c767d0`
([user abstraction](../RE-010-node115-user-abstraction/README.md), [agent abstraction](../RE-010-node115-empty-key-handlers/README.md)).
The only store to the class byte +0x3c is in that function ([writer census](../RE-012-i11361-refused-writer-replies/README.md)).
Which requests does #115 answer without changing anything?

## Observations

Arguments: `rdi` reply, `rsi` exchange, `rdx` account, `rcx` caller, `r8b` mode, `r9b` flag. In order:

1. Vault collection at exchange +0xa18 (B-tree when the first word is `i64::MIN`, else the ring search `0x24cd450`). The
   account in it gives `0x15`, "Vault may not perform this action."
2. Only when the mode is 2 or more: the deployer checks. Each perpetual DEX record at +0x7c8 (count +0x7d0, stride 0x510)
   whose word +0x378 is not `i64::MIN` is compared with the 20 bytes at +0x70 of its record at +0x4a0, then with the fee
   recipient at +0x9a when byte +0x99 is set. Each token index in the list at +0x6c8 (ring form, or the iterator
   `0x238aaf0` in the other form) selects a token row at +0xb0 (stride 0x158, bounds checked) whose deployer is the option at
   +0x142/+0x143. Last, `0x420e470(account, exchange+0xd8)`, the active outcome deployer check. Any match gives `0x17f`,
   "Cannot set abstraction for deployer or fee recipient". A failed outcome check is dropped (`0x3d08df0`).
3. The class: byte +0x3c of the row that `0x2a8a770(exchange, account)` returns. `0x2a8a770` only reads: it searches the
   index at +0x970 and otherwise returns the lazy default row.
4. Flag set: the same class gives `0x1a2` with no write. A mode of 0 or 2 (`test bpl, 0xfd`) gives `0x181`, "Abstraction
   transition not allowed". Modes 1, 3 and 4 go to a transition.
5. Flag clear: classes 1, 3 and 4 (`bt 0x1a`) give `0x181`, and so does every mode but 3. Mode 3 from class 0 or 2 goes to
   a transition.

Only the low bytes of the mode and the flag are read. The mode is the class it asks for, in the order of the action
wire's `AbstractionKind`: 0 default, 1 disabled, 2 dexAbstraction, 3 unifiedAccount, 4 portfolioMargin.

## Method

`verify.py` runs the function's own bytes in `tools/x86_115.py` and stops at the two transition entries. 1,193 cases:
four vault shapes (ring, empty tree, leaf, two-level tree) with and without the account, all 5 × 5 × 2 mode, class and flag
values, seven perpetual DEX record sets (absent records, deployer, fee recipient), six token lists (both forms, wrapped ring,
listed and unlisted deployers), both outcome results and three cases with high bytes set in the mode and flag. Every hook checks
its arguments, and the class byte must be unchanged after every case. All 1,193 results equal the model `model()`. Six one-byte
changes to the target bytes are each detected. `vectors.tsv` holds the 130 distinct rows of facts, mode, flag and result.

## Implementation

`src/hl-node/src/block_actions/account_class.rs` holds the checks as `admit`. Its test reads `vectors.tsv`. In
`src/hl-node/src/block_actions.rs`, the five actions now become `Step::Abstraction` with the modes their handlers pass:
`userDexAbstraction` 1 + enabled, `userPortfolioMargin` 3 × enabled + 1, `userSetAbstraction` the kind, all with flag 1;
`agentEnableDexAbstraction` 2 and `agentSetAbstraction` the kind, with flag 0. Before the setter, another account named by a
user action must be a sub-account of the caller, or the reply is `0xeb` (`0x2c00d20`).

The block is still refused (inference that these are needed for safety, not #115 behavior):

- for a transition, which is not reconstructed;
- when the caller is a vault or a sub-account, because the vault override `0x2a8ab70` and the alias at +0x3ca0 are not
  reconstructed; and when a named sub-account is restricted;
- from mode 2 on, without the deployment state, with any HIP-3 DEX (the meaning of +0x378 is not known), or when the account
  deploys a token or is an active outcome deployer (which tokens the list at +0x6c8 holds is not known).

Tests: `account_class` checks all 130 vector rows; four `block_actions` tests cover the decoded modes, the replies
without a state change, the token deployers and the refused paths; `tests/refused_writer_replies.rs` runs six signed
blocks through `NodeEngine`. Two source faults (class mask `0x1b`, deployer checks from mode 3) each fail the vector
test. The full `hl-node` suite passes: 1,150 tests in 154 binaries at the base; after the rebase 1,182 pass and 2 `verify_gossip` tests fail only when run in parallel (both bind one loopback address on port 4001; they pass with `--test-threads=1`).

No `hl-node` state is written. Every account has class 0 unless the deployment inputs give one, because the setter's write is
the only writer and it is still refused.

## Reproduce

```sh
p=research/work-items/RE-012-i11358-account-class-setter-admission
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- abstraction account_class
(cd $p && sha256sum -c MANIFEST.sha256)
```

`offline.log` holds the results. Tools: Python 3.12.3, GNU objdump 2.42 for reading only, rustc 1.95.0.

## Limitations

- The transitions, which are the paths that change state, are open. `userDexAbstraction` with `enabled: false`, both
  `userPortfolioMargin` values and `userSetAbstraction` to disabled, unifiedAccount or portfolioMargin still refuse the block
  from class 0.
- The hooks stand in for `0x24cd450`, `0x238aaf0`, `0x420e470` and `0x2a8a770`; their bodies are not interpreted here.
- Next question: the transition at `0x2c76d9e` for mode 1 (disabled), the first one a user can reach from class 0.
