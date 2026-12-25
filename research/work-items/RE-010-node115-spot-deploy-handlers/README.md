# Spot deploy handler, three copies

- Component: action-dispatch; dependencies: none. Issues: #3924.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `03bddc8a0a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (8,487 bytes, 8,073 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2948700` | 2,759 | lookup-u16 | `node115_spot_deploy_handlers::spot_deploy::spot_deploy::<430>` |
| `0x5439240` | 2,864 | main-u16 | `node115_spot_deploy_handlers::spot_deploy::spot_deploy::<3358>` |
| `0x5439d70` | 2,864 | main-u16 | `node115_spot_deploy_handlers::spot_deploy::spot_deploy::<430>` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units; `lookup-u16` is `harness/Cargo.toml`, 16 units.

**What the function does** (offsets from the code; 0x5439240 works on the longer state layout, 0x5439d70 on the shorter one). `fn(out: &mut Result<Reply, Error>, action, user, state)`, the handler
of the sixteen spot deploy actions. The error record has 0x70 bytes; an error is stored under reply tag 0xf.

1. State flag at +0x42ac (long layout +0x4e1c) set: error 0x108.
2. Owner check of the action (0x55cee20 or 0x55cf140, RE-004-node115-spot-deployer-check).
3. The signer's row in the index map at +0x968 (long +0x14d8), or a lazily built empty row. Byte +0x3c of the row is the account kind. Kind 4 needs the setting at +0x7b8 to be 1; the
   others pass if the byte at +0x7b9 is not 0 or the kind is below 3. Otherwise error 0x185.
4. Token class check (0x55cd180 or 0x55cd510, RE-004-node115-spot-token-class-check).
5. A match over the action (niche in the first word, jump table of 16 blocks). "Token" below means that the token index is tested against the length of the token vector (+0xb8), error 0xfa.

| Variant | Steps | Callee (0x5439240 / 0x5439d70) |
| --- | --- | --- |
| 0 | clone of the token specification, its guard 0x50bb890, registration with 100,000 and two `None`; reply 8 with the new token | 0x55c1f80 / 0x55c19f0 |
| 1 | specification, optional text and a number; reply 8 | 0x55cb700 / 0x55cb9e0 |
| 2 | 0x3bfa810 on the token; a third list is refused in mode 3 (error 0x91); at most 10,000 rows in each of the three lists (error 0x158) | 0x55c9dd0 / 0x55c8fe0 |
| 3 | 0x3bfa810, text of at most 100 bytes, a flag, the mode | 0x55c2db0 / 0x55c2510 |
| 4 | two tokens; reply 9 with the new pair | 0x55caf60 / 0x55cae20 |
| 5 | pair index below 10,000 and below the number of pairs (error 0x66), two texts of at most 100 bytes, two numbers; three numbers must stay below 0x0ccccccccccccccc (error 0x154); then 0x54c6a10 / 0x54c6c90 with 1 | 0x55cbcc0 / 0x55cc610 |
| 6 | mode 3 needs the state byte +0x37d9 (long +0x4349), else error 0x91; token, address, EVM extra wei decimals (signed byte at action +0x24; the callee accepts -2 to 18, else the text "EVM extra wei decimals must be between -2 and 18" under error 0xee) | 0x55c5f40 / 0x55c6080 |
| 7 | token, clone of a text of at most 100 bytes | 0x55c5da0 / 0x55c5e70 |
| 8 | token, clone (0x542bad0) of an annotation record of 0x60 bytes | 0x55c6310 / 0x55c61c0 |
| 9 | token, text of at most 100 bytes read by 0x421e240 | 0x55ced50 / 0x55cec80 |
| 10 | text of at most 100 bytes, cloned, tested by 0x446ab10; three messages under error 0xee: "deployer label must be between 2 and 4 characters long", "deployer label cannot use canonical name", "deployer label only accepts lower case characters" | 0x55c8e20 / 0x55c8c60 |
| 11 | token, not tested here | 0x55cb3d0 / 0x55cb0a0 |
| 12 | token, address, flag | 0x55c7b00 / 0x55c7e10 |
| 13 | token | 0x55cd070 / 0x55ccf60 |
| 14 | token, constant 0 | 0x55c3ea0 / 0x55c3680 |
| 15 | token below the token count; the callee disables a quote token (error text "quote token is not currently enabled"; 0x2c53550 in the third copy) | 0x55c49c0 / 0x55c46c0 |

Variants without a stated reply answer with tag 0xe.

**Observed**: offsets, sizes, constants, texts, error tags, order of the steps, call targets. **Inferred**: all names (action, field and callee names), and the types behind the two setting bytes: +0x7b8 is modelled
as an enum of which only the comparison with 1 is observed, +0x7b9 as a bool.

**What decided the match**: every step is `?`; the checks 1 to 4 are one helper that returns `Result<(), Error>` and that LLVM, not rustc, inlines; the account lookup happens inside the function that
decides about the kind; the texts of variant 5 and the pair test are small helpers of the same sort; state type and helpers are in a module of their own.

A third copy, 0x2948700 (2,759 bytes, shorter layout), calls the account lookup with its empty-row default (0x2a8a770) where the other two contain it. All three come from one source; for this copy the feature
`lookup-call` puts `#[inline(never)]` on the lookup. Its callees are a set of their own: 0x2c58950 (owner check), 0x2c57b00 (token class), 0x25d5bb0, 0x2c51f20, 0x2c56db0, 0x2c55a20, 0x2c52480, 0x2c56940, 0x2c57090, 0x2becfd0,
0x2c54260, 0x2c54190, 0x2c543a0, 0x2c58880, 0x2c55890, 0x2c56a80, 0x2c55040, 0x2c579f0, 0x2c52d30, 0x2c53550. The test of the kind has to be written `(kind == 4 && setting == 1) || (kind != 4 && (byte || kind < 3))`:
as `if`/`else` or `match` the same condition gives another branch in 0x2948700 (`cmp cl, 1; jne` for `je` on the flags of the `or`), because the accepting block then follows the test directly at instruction selection.

**Build devices**: the feature `lookup-call` (above); size tests in small helpers that vanish once the types are known (macro `fat`) keep rustc's MIR inliner away from them; `#[inline(never)]` on the callees that the node calls out of line, whose
bodies are stand-ins; `keep_all` takes the addresses of the callees, so that their constant arguments stay; the crate `lower` stands for the callees of other crates. The result is the same with 2, 4, 8 and 16 codegen units; at 1 unit none is equal (0x5439240 and 0x5439d70 come out at 2,830 bytes).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 71 referenced symbols: 66 different body; 2 equal body; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `node115_spot_deploy_handlers::state::check_class::<430>` | `0x55cd510` | Spot deploy token class check, copy called by the handler: every token that the  (RE-004-node115-spot-token-class-check) | different body: 148 bytes built, 897 in the node |
| `node115_spot_deploy_handlers::state::check_class::<3358>` | `0x55cd180` | Spot deploy token class check, copy called by the handler: every token that the  (RE-004-node115-spot-token-class-check) | different body: 148 bytes built, 897 in the node |
| `node115_spot_deploy_handlers::state::freeze_user::<430>` | `0x55c7e10` | ExM::cancel_user_books (RE-006 order-book reconstruction; lead l1/src/books.rs:1 (RE-006-i3915-disable-quote) | different body: 178 bytes built, 773 in the node |
| `node115_spot_deploy_handlers::state::freeze_user::<3358>` | `0x55c7b00` | ExL::cancel_user_books (RE-006 order-book reconstruction; lead l1/src/books.rs:1 (RE-006-i3915-disable-quote) | different body: 178 bytes built, 773 in the node |
| `node115_spot_deploy_handlers::state::enable_quote::<430>` | `0x55c3680` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_28node115_spot_deploy_handlers5state12en (RE-010-node115-spot-deploy-handlers) | different body: 178 bytes built, 2067 in the node |
| `node115_spot_deploy_handlers::state::enable_quote::<3358>` | `0x55c3ea0` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_28node115_spot_deploy_handlers5state12en (RE-010-node115-spot-deploy-handlers) | different body: 178 bytes built, 2067 in the node |
| `node115_spot_deploy_handlers::state::user_genesis::<430>` | `0x55c8fe0` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_28node115_spot_deploy_handlers5state12us (RE-010-node115-spot-deploy-handlers) | different body: 213 bytes built, 3558 in the node |
| `node115_spot_deploy_handlers::state::user_genesis::<3358>` | `0x55c9dd0` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_28node115_spot_deploy_handlers5state12us (RE-010-node115-spot-deploy-handlers) | different body: 213 bytes built, 3558 in the node |
| `node115_spot_deploy_handlers::state::disable_quote::<430>` | `0x55c46c0` | ExM::quote_off (RE-006 order-book reconstruction; lead l1/src/books.rs:19:47) (RE-006-i3915-disable-quote) | different body: 155 bytes built, 762 in the node |
| `node115_spot_deploy_handlers::state::disable_quote::<3358>` | `0x55c49c0` | ExL::quote_off (RE-006 order-book reconstruction; lead l1/src/books.rs:19:47) (RE-006-i3915-disable-quote) | different body: 155 bytes built, 762 in the node |
| `node115_spot_deploy_handlers::state::enable_freeze::<430>` | `0x55cb0a0` | token freeze set enabled before genesis, second copy (RE-010-i3919-exchange-relocations-wave3) | different body: 155 bytes built, 816 in the node |
| `node115_spot_deploy_handlers::state::enable_freeze::<3358>` | `0x55cb3d0` | token freeze set enabled before genesis, third copy (RE-004-spot-freeze-and-links) | different body: 155 bytes built, 816 in the node |
| `node115_spot_deploy_handlers::state::register_spot::<430>` | `0x55cae20` | SpotDeploy pair guard compact (RE-010-node115-dispatch-spot-pairs) | different body: 188 bytes built, 308 in the node |
| `node115_spot_deploy_handlers::state::register_spot::<3358>` | `0x55caf60` | SpotDeploy pair guard extended (RE-010-node115-dispatch-spot-pairs) | different body: 188 bytes built, 308 in the node |
| `node115_spot_deploy_handlers::state::revoke_freeze::<430>` | `0x55ccf60` | spot::SpotMetaB::revoke_freeze (Wave-20 fp-l1 reconstruction; lead l1/src/spot_m (RE-004-i3908-assets-relocations) | different body: 155 bytes built, 270 in the node |
| `node115_spot_deploy_handlers::state::revoke_freeze::<3358>` | `0x55cd070` | spot::SpotMetaB::revoke_freeze (Wave-20 fp-l1 reconstruction; lead l1/src/spot_m (RE-004-i3908-assets-relocations) | different body: 155 bytes built, 270 in the node |
| `node115_spot_deploy_handlers::state::set_fee_share::<430>` | `0x55cec80` | assets SpotMeta::set_deployer_trading_fee_share_a (RE-004-node115-stream-e1-thin (RE-001-node115-first-party-wave5-consolidation) | different body: 170 bytes built, 199 in the node |
| `node115_spot_deploy_handlers::state::set_fee_share::<3358>` | `0x55ced50` | assets SpotMeta::set_deployer_trading_fee_share_b (RE-004-node115-stream-e1-thin (RE-001-node115-first-party-wave5-consolidation) | different body: 170 bytes built, 199 in the node |
| `node115_spot_deploy_handlers::state::set_full_name::<430>` | `0x55c5e70` | assets SpotMeta::set_full_name (RE-004-node115-stream-e1-orderbook-assets-logic- (RE-004-i3908-assets-relocations) | different body: 223 bytes built, 206 in the node |
| `node115_spot_deploy_handlers::state::set_full_name::<3358>` | `0x55c5da0` | assets SpotMeta::set_full_name (RE-004-node115-stream-e1-orderbook-assets-logic- (RE-004-i3908-assets-relocations) | different body: 223 bytes built, 206 in the node |
| `node115_spot_deploy_handlers::state::check_deployer::<430>` | `0x55cf140` | Spot deploy owner check, state with the validator set at +0x3f08: the deployer o (RE-004-node115-spot-deployer-check) | different body: 170 bytes built, 786 in the node |
| `node115_spot_deploy_handlers::state::check_deployer::<3358>` | `0x55cee20` | Spot deploy owner check, state with the validator set at +0x4a78: the deployer o (RE-004-node115-spot-deployer-check) | different body: 170 bytes built, 786 in the node |
| `node115_spot_deploy_handlers::state::register_token::<430>` | `0x55c19f0` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_28node115_spot_deploy_handlers5state14re (RE-010-node115-spot-deploy-handlers) | different body: 291 bytes built, 1413 in the node |
| `node115_spot_deploy_handlers::state::register_token::<3358>` | `0x55c1f80` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_28node115_spot_deploy_handlers5state14re (RE-010-node115-spot-deploy-handlers) | different body: 291 bytes built, 1413 in the node |
| `node115_spot_deploy_handlers::state::set_annotation::<430>` | `0x55c61c0` | exchange Exchange<A>::spot_deploy_set_token_annotation copy 2 (l1/src/exchange/i (RE-001-node115-first-party-wave9-consolidation) | different body: 278 bytes built, 335 in the node |
| `node115_spot_deploy_handlers::state::set_annotation::<3358>` | `0x55c6310` | exchange Exchange<A>::spot_deploy_set_token_annotation copy 3 (l1/src/exchange/i (RE-001-node115-first-party-wave9-consolidation) | different body: 278 bytes built, 335 in the node |
| `node115_spot_deploy_handlers::state::register_token2::<430>` | `0x55cb9e0` | SpotDeploy timed optional string and token guard (RE-010-i3924-action-dispatch-relocations-wave3) | different body: 218 bytes built, 723 in the node |
| `node115_spot_deploy_handlers::state::register_token2::<3358>` | `0x55cb700` | SpotDeploy recording optional string and token guard (RE-010-i3924-action-dispatch-relocations-wave2) | different body: 218 bytes built, 723 in the node |
| `node115_spot_deploy_handlers::state::register_contract::<430>` | `0x55c6080` | assets SpotMeta::register_evm_contract (RE-004-node115-stream-e1-fees-book-logic (RE-001-node115-first-party-wave9-consolidation) | different body: 172 bytes built, 309 in the node |
| `node115_spot_deploy_handlers::state::register_contract::<3358>` | `0x55c5f40` | assets SpotMeta::register_evm_contract (RE-004-node115-stream-e1-fees-book-logic (RE-001-node115-first-party-wave9-consolidation) | different body: 172 bytes built, 309 in the node |
| `node115_spot_deploy_handlers::state::register_hyperliquidity::<430>` | `0x55cc610` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_28node115_spot_deploy_handlers5state23re (RE-010-node115-spot-deploy-handlers) | different body: 217 bytes built, 2383 in the node |
| `node115_spot_deploy_handlers::state::register_hyperliquidity::<3358>` | `0x55cbcc0` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_28node115_spot_deploy_handlers5state23re (RE-010-node115-spot-deploy-handlers) | different body: 217 bytes built, 2383 in the node |
| `node115_spot_deploy_handlers::state::genesis::<430>` | `0x55c2510` | UNMATCHED Assets: spot deploy genesis handler, exchange layout A (totals +0x968, (RE-004-node115-spot-deploy-genesis-55c2510) | different body: 194 bytes built, 2204 in the node |
| `node115_spot_deploy_handlers::state::genesis::<3358>` | `0x55c2db0` | UNMATCHED Assets: spot deploy genesis handler, exchange layout B (totals +0x14d8 (RE-004-node115-spot-deploy-genesis-55c2510) | different body: 194 bytes built, 2246 in the node |
| `node115_spot_deploy_handlers::state::fee_sweep::<430>` | `0x54c6c90` | Exchange<AuxNoop>::daily_fee_sweep (RE-004-node115-daily-fee-sweep-twins) | different body: 15 bytes built, 637 in the node |
| `node115_spot_deploy_handlers::state::fee_sweep::<3358>` | `0x54c6a10` | Exchange<AuxLive>::daily_fee_sweep (RE-004-node115-daily-fee-sweep-twins) | different body: 15 bytes built, 637 in the node |
| `node115_spot_deploy_handlers::state::set_label::<430>` | `0x55c8c60` | l1/dex_registry set deployer label: Err 0x108 when the state flag at +0x42ac is  (RE-007-node115-dex-registry-deployer-label) | different body: 213 bytes built, 439 in the node |
| `node115_spot_deploy_handlers::state::set_label::<3358>` | `0x55c8e20` | l1/dex_registry set deployer label: Err 0x108 when the state flag at +0x4e1c is  (RE-007-node115-dex-registry-deployer-label) | different body: 213 bytes built, 439 in the node |
| `node115_spot_deploy_handlers::state::user_state::<430>` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 117 bytes built, 367 in the node |
| `node115_spot_deploy_handlers::state::check_class::<430>` | `0x2c57b00` | Spot deploy token class check, copy called by the handler: every token that the  (RE-004-node115-spot-token-class-check) | different body: 148 bytes built, 897 in the node |
| 26 more in `records.json` | | | |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-spot-deploy-handlers/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-spot-deploy-handlers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
