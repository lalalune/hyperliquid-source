# RE-011: Differential Emulation of All 8 `BridgeRequest` Tags (`0x4526230`) and `to_agent_payload` (`0x4526e40`) in Node #115

- Component: `bridge` (`l1/src/bridge_request.rs`). Issue: #3917 (`behavior` gate of #356).
- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: static binary-interpreted differential vectors via `tools/x86_115.py` (binary is read as bytes, never
  executed). Does not flip `research/progress.json` gates.

## Coverage

`verify.py` executes the real `#115` machine code of `0x4526230` (`BridgeRequest::inner_hash`, jump table `0x7d3708`)
and `0x4526e40` (`BridgeRequest::to_agent_payload`) with **zero ABI or cryptographic stubs** (real `0x457cf20`
`<BridgeRole as Display>::fmt`, real `0x1778c60` `<ChainName as Display>::fmt`, real `0x141e3a0` `alloc::fmt::format`,
real `0x3675e90` `BTreeSet` converter, real ABI encoders `0x44e82d0`/`0x44e6980`/`0x3676390`/`0x3b5eaf0`/`0x44e8f00`/
`0x44e96a0`/`0x44ea040`/`0x44e6c40`, real word-flatten `0x4302cd0`, and real Keccak-256 `0x5cda910`/`0x5cdad40`).
Only allocator/libc memory primitives, `ContractKey`/`ContractLookup` (verifying the formatted `"Bridge2{Chain}"` key
and lookup mode), and panic capture (`0x64df830`) are hooked:

1. **`vectors.tsv` (`24` vectors covering ALL 8 `BridgeRequest` tags `0..=7`):**
   - Tag `0` (`ModifyRole`): `Locker`/`Finalizer` × `active ∈ {false, true}`, boundary nonces (`0`, `7`, `42`, `u64::MAX`).
   - Tag `1` (`ChangeDisputePeriodSeconds`), Tag `2` (`ChangeBlockDurationMillis`), Tag `3` (`ChangeLockerThreshold`):
     zero, standard, and `u64::MAX` boundary pairs.
   - Tag `4` (`UpdateValidatorSet`): empty set, 3-member set, tied-stake ordering (`(5,2,1)`/`(5,1,2)`/`(5,1,1)`/`(4,9,9)`),
     and `epoch = u64::MAX` (confirming descending `BTreeSet` iteration order in `0x3675e90`).
   - Tag `5` (`RequestWithdrawal`): standard, zero, and `u64::MAX` boundary inputs.
   - Tag `6` (`Unlock`): empty set, 3-member set, and tied-stake + `u64::MAX` epoch/nonce (confirming descending
     `BTreeSet` iteration order in `0x3675e90` for tag 6 as well).
   - Tag `7` (`InvalidateWithdrawals`): `0`, `1`, and `3` `bytes32` hashes with `nonce = 0`, `1001`, `u64::MAX`.
2. **`agent_vectors.tsv` (`24` vectors covering ALL 4 `ChainName` variants × 6 representative tags):**
   - Verifies `"Bridge2Local"`/`"Bridge2Sandbox"`/`"Bridge2Testnet"`/`"Bridge2Mainnet"`, lookup mode (`2` for Mainnet,
     `3` for non-Mainnet), `source == "a"`, `arb_chain_id` (`0xa4b1 = 42161` Mainnet vs `0x66eee = 421614` non-Mainnet),
     and exact 32-byte `connection_id = keccak256(zero12 || bridge_contract || inner_hash)`.
3. **Missing-contract panic control:** returning `present = 0` from contract lookup panics at `0x648f278`
   (`l1/src/bridge_request.rs:83:78`).
4. **10/10 `.text` instruction byte-patch negative controls:** flipping role cmp (`0x457cf23`), zeroing tag 1/2/3/5/6
   operands (`0x45266ac`, `0x45263bb`, `0x45264fc`, `0x45267ed`, `0x452695a`), mutating `source` `'a' -> 'b'`
   (`0x452704f`), mutating `0xa4b1` (`0x4527052`), mutating `0x66eee` (`0x4527057`), and mutating Mainnet lookup cmp
   (`0x4526eda`) each change the interpreted output.

## Rust Differential Replay

`src/bridge/tests/bridge_request_abi_emulated.rs` replays all **24/24** `inner_hash` vectors and all **24/24**
`to_agent_payload` vectors offline against `bridge::BridgeRequest` and `bridge::bridge2_contract_lookup_key`. Together
with `deposit_votes_emulated.rs` (`84` scenarios / `1,105` steps), `withdrawal_votes_emulated.rs` (`73` scenarios /
`1,184` steps, incl. `request_withdrawal`, `sign_withdrawal`, `vote_withdrawal_finalized`, `prune`),
`validator_set_votes_emulated.rs` (`63` scenarios / `1,336` steps, incl. `open_signature_round`,
`sign_validator_set_update`, `vote_validator_set_finalized`), `finalized_withdrawal_emulated.rs`, and the four
`ledger_recorder_*_emulated.rs` suites, all reconstructed `Bridge2State` and `BridgeRequest` paths are differentially
verified against interpreted `#115` machine code.

## Verification

Change types: non-ui

```sh
python3 research/work-items/RE-011-node115-bridge-request-abi-emulation/verify.py
python3 -m unittest tests.test_bridge_request_abi_emulation_115
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml --test bridge_request_abi_emulated
```

Runtime log: [offline.log](offline.log).
