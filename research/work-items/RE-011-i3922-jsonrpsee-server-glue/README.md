# RE-011 · #3922 · jsonrpsee server glue for evm-rpc

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Partial evm-rpc evidence. Nineteen complete `.eh_frame` ranges (link-time VAs,
exclusive ends) match a Rust harness built with the real crates.io `jsonrpsee` 0.26.1,
`alloy` 2.1.1 and `serde_json` 1.0.154 crates. All bytes are equal outside
relocation fields. Every relocation symbol maps to exactly one #115 destination
(86 symbols, 86 destinations) and the LSDA call-site tables are equal.

| Function | FDE | Bytes | Raw equal | Relocations | LSDA call sites |
| --- | --- | ---: | ---: | ---: | ---: |
| eth_feeHistory request poll (register_async_method closure) | 0x2d0bee0..0x2d0d282 | 5026 | 4658 | 98 | 39 |
| eth_usingBigBlocks method closure | 0x2cff780..0x2cffb34 | 948 | 875 | 20 | 9 |
| net_version method closure (chain id to decimal string) | 0x2cffb40..0x2cffd4c | 524 | 463 | 16 | 7 |
| eth_getTransactionCount method closure | 0x2cffd50..0x2d0028b | 1339 | 1246 | 26 | 10 |
| eth_getCode method closure | 0x2d00290..0x2d00804 | 1396 | 1303 | 26 | 10 |
| U64 method closure without params (eth_blockNumber, eth_gasPrice or eth_bigBlockGasPrice) | 0x2d00810..0x2d009ef | 479 | 436 | 12 | 6 |
| eth_getBalance method closure | 0x2d009f0..0x2d00f79 | 1417 | 1324 | 26 | 10 |
| eth_syncing method closure (Ok(false)) | 0x2d00f80..0x2d0108c | 268 | 234 | 9 | 5 |
| eth_maxPriorityFeePerGas method closure (Ok(U256::ZERO)) | 0x2d01090..0x2d011ae | 286 | 252 | 9 | 5 |
| U64 method closure without params (eth_blockNumber, eth_gasPrice or eth_bigBlockGasPrice) | 0x2d011b0..0x2d0138f | 479 | 434 | 12 | 6 |
| eth_chainId method closure | 0x2d01390..0x2d01516 | 390 | 345 | 12 | 6 |
| U64 method closure without params (eth_blockNumber, eth_gasPrice or eth_bigBlockGasPrice) | 0x2d016d0..0x2d018af | 479 | 434 | 12 | 6 |
| web3_clientVersion method closure (format with Chain Display) | 0x2d01520..0x2d016c2 | 418 | 366 | 14 | 6 |
| eth_getStorageAt method closure | 0x2d018b0..0x2d024d5 | 3109 | 2935 | 48 | 17 |
| jsonrpsee RpcModule::new for the Net or Web3 context | 0x2d0e8b0..0x2d0e97c | 204 | 168 | 9 | 4 |
| jsonrpsee RpcModule::new for the Net or Web3 context | 0x2d0e980..0x2d0ea4c | 204 | 168 | 9 | 4 |
| jsonrpsee RpcModule::new for the eth Server context | 0x2d0ea50..0x2d0eb57 | 263 | 212 | 13 | 6 |
| jsonrpsee ParamsSequence::next_inner | 0x2d0f2e0..0x2d0f597 | 695 | 644 | 14 | 5 |
| jsonrpsee ParamsSequence::optional_next | 0x2d0f5a0..0x2d0f8f0 | 848 | 784 | 17 | 7 |

Total 18,772 B, 17,281 B raw-equal, 402 relocation fields, 0 other differences.

## What the harness is

`harness/src/lib.rs` declares the eth, net and web3 APIs with `#[rpc(server)]`:
26 eth methods in #115 registration order, with argument names and types from
the #115 parameter strings. Methods with `with_extensions` follow the #115 polls.
The handler bodies are models. Async handlers are size-tuned stand-ins
(`body!(N, ...)` keeps an N-word live pad so each coroutine frame matches). Sync
handlers call private `#[inline(never)]` functions, so the closures call them
directly as #115 does. Reply types are chosen by size and niche (`Tx`, `Receipt`,
`Block`; `FeeHistory` is the real alloy type). `filler.rs` and the `J*` junk
items exist only to steer the codegen-unit partition with 18 units. They are
not claimed to exist in #115. A different partition changes inlining and these
windows no longer match.

The following first-party behaviour is visible in the matched closures:

* `eth_syncing` returns `Ok(false)` and `eth_maxPriorityFeePerGas` returns
  `Ok(U256::ZERO)` without calling out.
* `eth_chainId` and `net_version` both read the chain id from the per-chain
  config; `net_version` formats it as a decimal `u64` string.
* `eth_usingBigBlocks` calls one function with the address and wraps its
  boolean.

The three U64 closures at 0x2d00810, 0x2d011b0 and 0x2d016d0 are equal apart
from their callee, so the bytes do not say which of `eth_blockNumber`,
`eth_gasPrice` and `eth_bigBlockGasPrice` each one serves. Likewise the
`RpcModule::new` copies at 0x2d0e8b0 and 0x2d0e980 differ only in a GOT slot,
and both slots hold the same `Arc::drop_slow` (0x5a8c0f0, frees 0x18 bytes, drops
nothing), so which copy belongs to net and which to web3 is not determined.

Contexts. The web3 closure formats its context in place (Arc data at +0x10)
through GOT 0x64e0f30, which holds 0x1778c60, the already registered
`Chain::fmt` Display for Local, Sandbox, Testnet and Mainnet. So the harness uses
`Web3(Chain)` and `format!("hyperliquid evm {}", self.0)`. With
`RpcResult<String>` as the return type the closure is 427 B; with a plain `String`
it is byte-identical, so the harness returns `String`. The eth context is 0x3f0
bytes. Its `ArcInner` drop (0x2deeea0) drops an Arc at +0x3d8, a 0x78-byte value
at +0, an Arc at +0x3e0 and a 0x360-byte value at +0x78, in that order. The harness
`Server` declares fields in that drop order with stand-in types of those sizes, plus
`Chain` last. A compile-time assertion checks that rustc places them at the same
offsets. The stand-in field types are not claimed to be the originals.
A junk `RpcModule::new(String)` keeps the codegen-unit partition that the
matched polls need.

## Attribution

The poll and method closures are generated by the `#[rpc]` macro in the evm-rpc
crate and contain inlined first-party handler code. They are registered under
evm-rpc like the earlier request-poll windows (batches 7 and 11).
The three `RpcModule::new` copies and the two `ParamsSequence` functions are plain jsonrpsee code
and carry `dependency: vendored-crates`.

## Reproduce

From the repository root, with rustc 1.95.0, the locked crates in the cargo
cache, Python 3 and pyelftools (rebuild only):

```sh
p=research/work-items/RE-011-i3922-jsonrpsee-server-glue
python3 -B $p/verify.py --self-test
python3 -B $p/verify.py --rebuild --self-test
(cd $p && sha256sum -c MANIFEST.sha256)
```

The build uses release opt-level 3, ThinLTO, overflow checks, 18 codegen units
for the harness crate, `-C save-temps` and `--target x86_64-unknown-linux-gnu`.
The verifier reads the post-LTO `app-*.rcgu.o` objects. It masks only four-byte
PC32, PLT32 and GOTPCREL fields and checks the one-to-one symbol and
destination map across all nineteen windows. It rejects five corruptions:
a flipped byte, a short extent, a missing field, a swapped symbol and a missing
LSDA row. `offline.log` is the raw output of these commands. No executable was
built from target bytes and the node was not run.

## Limits

Only these nineteen bodies qualify. The handler bodies, the store, the reply
types and the eth context field types are models. Still open in the same harness:
the eth_call, eth_estimateGas and eth_getLogs polls, and four polls that differ
only by the order of two landing pads (0x2d07e10, 0x2d0ab90, 0x2d04540,
0x2d058b0). The evm-rpc identity gate stays open.
