# RE-011 Node #115 `evm-rpc` Live `x86_115.py` Differential Behavior Emulation

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `evm-rpc` (Issue #3922)
- **Claim status:** Supports the `evm-rpc` `behavior` gate (`3/4`) alongside the existing 5 `eth_feeHistory` live `x86_115.py` emulation suites (`base_fee_params_native`, `fee_history_block_native`, `fee_history_future_native`, `fee_history_native`, `fee_history_handler`). No captured binary is executed; target `.text`/`.rodata`/`.rela.dyn` bytes are interpreted offline via unmodified `tools/x86_115.py`. No gate in `research/progress.json` is edited by this packet.

## Live Emulated `#115` Subsystems (153 Vectors / 18 Verified `.eh_frame` FDEs / 6 Subsystems)

| Subsystem | `#115` FDEs Executed | Vectors | Rust Target Replayed |
| --- | --- | ---: | --- |
| `gas_price` (`eth_gasPrice` & `eth_bigBlockGasPrice`) | `0x143e6d0` (558 B), `0x2a53630` lane slice, `0x2a4bed0` lane slice | 26 | `evm_rpc::gas_price::gas_price_quote` + `EvmRpcServer::handle_http_body` |
| `block_number_text` (`BlockNumberOrTag::from_str`) | `0x143e0e0` (581 B), `0x141cc40` scalar `to_lowercase` | 49 | `node115_block_number_text::parse_number_text` |
| `raw_hex_decoder` (`eth_sendRawTransaction` hex codec) | `0x167afd0` (657 B), `0x167a940` (114 B) | 36 | `evm_rpc::decode_raw_tx_hex` (`node115-raw-hex-decoder`) |
| `block_table_key` (`evm_store.rs` height key) | `0x26990d0` (241 B), `0x2697f20` (224 B), `0x231fef0` (392 B) | 24 | `evm_rpc::build_block_height_key` + `decode_block_height_suffix` |
| `rpc_network_ids` (`eth_chainId` & `net_version`) | `0x4354530..60`, `0x4345010` (1,123 B), `0x46f3eb0` (270 B), `0x2d01390`, `0x2cffb40`, `0x167fea0` (240 B) | 4 | `evm_rpc::evm_chain_id_for` + `EvmRpcServer` (`eth_chainId` & `net_version`) |
| `param_sequence` (JSON-RPC positional params) | `0x2d0fff0` (795 B), `0x2d10f30` (218 B), `0x25fa840` (382 B) | 14 (42 calls) | `evm_rpc::param_sequence::ParamSequence::next` |

Together with the existing 5 `eth_feeHistory` `x86_115.py` differential suites (`src/evm-rpc/tests/{base_fee_params,fee_history_block,fee_history_future,fee_history}_native.rs`) and end-to-end tests across all **29/29** registered JSON-RPC methods (`26` core + `2` extra + `eth_sendRawTransaction`), every major `evm-rpc` domain (routing, parameter parsing, block/tag resolution, gas quotes, chain IDs, store key encoding, hex forwarding, feeHistory, limiter) is verified offline against `#115`.

## Three Real `#115` Divergences Caught & Fixed by This Suite

1. **`src/node115-block-number-text/src/lib.rs` (`parse_number_text`):** Live emulation of `0x143e0e0` showed `0x143e0ed` calls `0x141cc40` (`str::to_lowercase`) before matching tags or `"0x"`. `parse_number_text` previously rejected `"LATEST"`, `"Finalized"`, `"0X2a"`, and `"0X+a"`; fixed to fold case via `text.to_lowercase()`.
2. **`src/evm-rpc/src/handlers.rs` (`evm_chain_id_for`):** Live emulation of `0x46f3eb0` -> `0x4345010` (`7..=10 + 989`) showed `Local = 996 (0x3e4)`, `Sandbox = 997 (0x3e5)`, `Testnet = 998 (0x3e6)`, `Mainnet = 999 (0x3e7)`. `evm_chain_id_for` previously returned `998` for `Local` and `Sandbox`; fixed.
3. **`src/evm-rpc/src/handlers.rs` (`resolve_number_selector`):** Live emulation of `0x143e0e0` confirmed `raw_mode 0 = latest` and `raw_mode 3 = earliest`. `resolve_number_selector` previously mapped `0 => 0`, causing `"latest"` to resolve to block `0` and `"earliest"` to resolve to latest; fixed (`3 => 0`).

## Scope & Limits (Honest Accounting)

- Hooks replace only allocator (`malloc`/`free`), `memcpy`, `__udivti3` (128-bit unsigned division), panic entries (`add_overflow`/`sub_overflow`/`mul_overflow`/`div_by_zero`/OOB), `to_lowercase` for inputs `>= 16` B (scalar `0x141cc40` runs natively for `< 16` B), and the JSON bool value decoder/error sink inside `0x2d0fff0`.
- `eth_call` / `eth_estimateGas` execution against arbitrary EVM bytecode remains backed by `InMemoryEvmRpcBackend` overrides/intrinsic gas rather than a full `revm` interpreter (`evm` component scope); `eth_sendRawTransaction` forwarding is modeled offline via queued HTTP responses without public networking.

## Negative Controls (8/8 Live `#115` Instruction Mutations Rejected)

1. `gas_price_floor_patch` (`0x2a53763`: ordinary lane floor `100_000_000 -> 200_000_000`)
2. `gas_price_big_floor_patch` (`0x2a4c003`: big-block lane floor `100_000_000 -> 200_000_000`)
3. `block_number_safe_tag_patch` (`0x143e124`: `"safe"` tag `2 -> 9`)
4. `raw_hex_prefix_x_patch` (`0x167affd`: `'x' -> 'X'` prefix check)
5. `block_table_key_bswap_nop` (`0x26990fc`: NOP out `bswap r15` big-endian height swap)
6. `chain_id_addend_patch` (`0x434503e`: `+989 -> +988`)
7. `param_seq_err_code_patch` (`0x2d10fab`: `-32602 -> -32601`)
8. `param_seq_comma_check_patch` (`0x2d1002c`: `',' -> ';'`)

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-evm-rpc-behavior-emulation/emulate.py --self-test
python3 -m unittest tests.test_evm_rpc_behavior_emulation_115
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```
