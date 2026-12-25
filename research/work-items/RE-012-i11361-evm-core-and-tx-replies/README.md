# RE-012-i11361-evm-core-and-tx-replies

Target: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope

Grounds the remaining 14 `/evm` JSON-RPC routes in `RE-012-i11361-request-inventory` against node `#115` and `hl-node`'s loopback HTTP `/evm` server — bringing `#115` packet coverage of all answered `/info` + `/evm` routes in the inventory to **81/81 (100%)**:

1. **`eth_chainId`**, **`net_version`**, **`web3_clientVersion`** (`0x2d01390`, `0x2cffb40`, `0x2d01520`): live-interpreted `ChainSpec` (`0x434503b`, `selector + 989` -> `996..999` / `0x3e4..0x3e7`) and `Chain::fmt` (`0x1778c60` -> `Local`/`Sandbox`/`Testnet`/`Mainnet`) with `"hyperliquid evm "` template at `0x4378ea`.
2. **`eth_syncing`** (`0x2d00f80`) & **`eth_maxPriorityFeePerGas`** (`0x2d01090`): live-interpreted constant replies `false` and `"0x0"`.
3. **`eth_gasPrice`** (`0x2a53630`) & **`eth_bigBlockGasPrice`** (`0x2a4bed0`): live-interpreted absent-parent floor (`0x5f5e100` = `100,000,000` wei) and EIP-1559 next-base-fee calculation (`0x143e6d0`, denominator 8, elasticity 2, clamped to `0x5f5e100`) on small (`+0x3b40`) and big (`+0x3ef0`) lanes.
4. **`eth_usingBigBlocks`** (`0x2a38440` -> `0x2c68e80`): live-interpreted `Exchange + 0x4b68` user lookup reading `using_big_blocks` at `+0x1c` (`false` via default `OnceLock` at `0x64fd9f8`, `true` when set).
5. **`eth_getBlockTransactionCountByHash`** (`0x2a28c80`), **`eth_getBlockTransactionCountByNumber`** (`0x2a29310` -> `0x2a0c2d0`), **`eth_getTransactionByBlockHashAndIndex`** (`0x2a29760`), **`eth_getTransactionByBlockNumberAndIndex`** (`0x2a29d30` -> `0x2a0c920`), **`eth_getTransactionByHash`** (`0x2a267a0`): live-interpreted `pending -> null` via `0x2a0bf50` plus loopback HTTP parity on sealed blocks, missing heights (`-32603`), missing hashes (`null`), and out-of-range indices (`null`).
6. **`eth_sendRawTransaction`** (`0x1751305` -> `0x16b3c40` -> `0x17480e0`): selector dispatch anchor (`+0xc8`), offline `-32000` refusal without network forwarding, and `-32602` parameter validation.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i11361-evm-core-and-tx-replies/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_i11361_evm_core_and_tx_replies_115.py
(cd research/work-items/RE-012-i11361-evm-core-and-tx-replies && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_core_and_tx_replies
```
