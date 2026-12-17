# RE-011-i3917: Node #115 `Bridge2` Quorum, Signing, Finalization, and Pruning Semantics

- **Component ID:** `bridge` (Issue `#3917`)
- **Target release & SHA-256:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status:**
  - **Observations:** Exact FDE extents (`work/index/node-115-fde.tsv`), 14 `.text` instruction anchors, 15 `Bridge2` struct field offsets from `0x44d2370`, 128-bit quorum comparison (`0x422e243..0x422e261`), `u16` error discriminants (`0x37`, `0x7e`, `0x94`, `0x12e`, `0x154`, Ok `0x1a2`), and 3-word `BridgeTime` pruning comparison (`0x44d79a2..0x44d79f8`).
  - **Inferences:** Rust method names (`has_bridge_quorum`, `vote_eth_deposit`, `sign_withdrawal`, `vote_withdrawal_finalized`, `sign_validator_set_update`, `vote_validator_set_finalized`, `prune`) and clean-room `Bridge2State` container organization in `src/bridge/src/machine.rs`.
  - **Unresolved:** Full in-binary `L1Map`/`VecDeque` physical node layouts, live secp256k1 ECDSA key recovery wiring inside `src/bridge` (caller-injected verifier callback is used in `src/bridge/src/machine.rs`), and whole-component compiled-byte identity for all `bridge` functions.
- **Scope included:** Static disassembly of 8 node `#115` FDEs (`9,267 B`) covering `Bridge2` quorum arithmetic, field offsets, withdrawal signing, validator-set signing/finalization, and deposit/withdrawal pruning; clean-room Rust reconstruction in `src/bridge/src/machine.rs` and boundary/adversarial tests in `src/bridge/tests/state_machine.rs`.
- **Scope excluded:** Live Arbitrum/Hyperliquid networking, proprietary binary execution, private key signing, and whole-ELF `identity` gate claims.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3917-bridge2-state-machine-115/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_bridge_i3917_state_machine_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```

- Tools: `python3`, GNU `objdump`, `rustc 1.95.0` (`cargo +1.95.0 test --offline --locked`), `work/index/node-115-fde.tsv`.
- Side effects: none (read-only ELF inspection and offline Rust unit/integration tests).

## Evidence

All coordinates are virtual addresses (VA) mapped via ELF `PT_LOAD` program headers in `artifacts/node/115/hl-node`, with boundaries verified against `work/index/node-115-fde.tsv`:

| FDE VA Range | Size (B) | Role | Key Verified Anchors |
| --- | ---: | --- | --- |
| `0x422e0f0..0x422e273` | 387 | Stake quorum predicate | `0x422e243`: `2u128 * total_stake < 3u128 * voted_stake` (`setb`), checked `u64` sum overflow -> `false` |
| `0x36c7f70..0x36c8424` | 1,204 | Epoch stake lookup | Resolves epoch validator set and invokes `0x422e0f0` |
| `0x3f0e920..0x3f0eb08` | 488 | Vote tracker wrapper | Calls `0x368b9d0` and returns `1` on quorum reached |
| `0x44d2370..0x44d279a` | 1,066 | `Bridge2::serialize` | Establishes all 15 `Bridge2` field offsets (`+0x00 r` through `+0x1e4 oaw`) |
| `0x44d69f0..0x44d7210` | 2,080 | Validator-set signing | ECDSA recovery (`0x7e`), 20-byte signer mismatch (`0x12e`), Ok (`0x1a2`) |
| `0x44d7210..0x44d7860` | 1,616 | Withdrawal signing | `0x44d7270` cap `0x0ccc_cccc_cccc_cccc` (`0x154`), tag `5`, `0x7e`, `0x94`, `0x1a2` |
| `0x44d7860..0x44d7b10` | 688 | `Bridge2::prune` | Advances `+0x1d0` (`last_pruned_deposit_block_number`) over `+0x160` (stride `0x68`) and prunes `+0x1a0` |
| `0x44d7f10..0x44d83e2` | 1,234 | Validator-set finalization | Expected-set mismatch (`0x37`), `target_epoch <= current_epoch` no-op (`0x44d807c`), quorum epoch store `+0x58` (`0x44d80da`) |

Raw machine-readable anchors and FDE bounds are committed in `records.json` and checked by `verify.py` with 4 negative/corruption controls (`NC1`–`NC4`).

## Implementation and comparison

- Independent clean-room Rust (`#![forbid(unsafe_code)]`, MIT): `src/bridge/src/machine.rs`, re-exported by `src/bridge/src/lib.rs`, with pinned `src/bridge/Cargo.lock` (`rustc 1.95.0`, `--offline --locked`).
- Boundary and adversarial tests (`src/bridge/tests/state_machine.rs`):
  - Exact `2/3` tie rejected (`200/300` -> `false`), `201/300` -> `true`, `0/0` -> `false`, `u64::MAX` exact `u128` boundary, checked `u64` sum overflow -> `false`.
  - Deposit voting deduplication, unknown-validator rejection, balance overflow atomicity, already-finalized replay rejection, and pruned-block rejection.
  - Withdrawal `0x0ccc_cccc_cccc_cccc` boundary (`0x154`), balance underflow atomicity (`"bridge2 withdrawal balance bug"`), ECDSA recovery failure (`0x7e`), signer mismatch (`0x12e`), missing/finalized withdrawal (`0x94`).
  - Validator-set mismatch (`0x37`), stale-epoch no-op (`0x1a2`), quorum epoch advance + signature pruning, and exact 3-word `BridgeTime` pruning (`<= cutoff` pruned, `> cutoff` retained).

## Results and limitations

- Verified FDEs: `8 / 8` (`9,267 B`) against `work/index/node-115-fde.tsv`.
- Verified `.text` instruction anchors: `14 / 14` raw bytes matched against `artifacts/node/115/hl-node`.
- Negative controls: `4 / 4` rejected as expected (`NC1`–`NC4`).
- Gate request: **none** (this packet advances `#3917` behavioral and structural coverage without flipping `identity` or altering `research/progress.json`).

## Correction (2026-12-17): deposit votes

None of the eight functions above handles a deposit vote, so `vote_eth_deposit` and its tests (unknown validator,
balance overflow, replay and pruned block) had no target evidence. #115 behaves differently in most of these cases.
The model now follows `0x44d6400` and `0x44d6680`; see the
[deposit vote packet](../RE-011-node115-bridge-deposit-votes/README.md).
