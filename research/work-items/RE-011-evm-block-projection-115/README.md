# RE-011: materialize an ordinary EVM block and select its transaction view

- Component: EVM RPC and store
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source baseline: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`
- Scope: populated `eth_getBlockByHash` and `eth_getBlockByNumber`, from decoded selector through a shared block reader, owned intermediate and two transaction result variants
- Coordinates: ELF link-time virtual addresses before load bias

This packet follows the EVM block object. [PR #2568](https://github.com/lalalune/hyperliquid-source/pull/2568) traces the consensus RPC update channel and its `block_hash_to_signed_block` store. [HL115-076](../RE-010-node115-rpc-store-fifo/README.md) establishes replacement and FIFO eviction in that store. This work uses the EVM `BlockReader::block` path. The same reader appeared as a dependency of [receipt selection](https://github.com/lalalune/hyperliquid-source/pull/8029). The question here is how an ordinary EVM block becomes an owned RPC result, including when the original transaction records are discarded. The public method accepts a Boolean transaction-view parameter. [Ethereum Execution APIs 1.0.0-beta.7](https://ethereum.github.io/execution-apis/api/methods/eth_getBlockByNumber/)

## Reproduce

Run from the repository root with the pinned artifact:

```sh
python3 -B research/work-items/RE-011-evm-block-projection-115/verify.py
```

The verifier reads the binary as data with Python 3.14.7 and the repository ELF and FDE parsers. Selected raw instruction windows were located with Capstone 5.0.7 in x86-64 mode. The manifest checks the retained windows, verifier and log.

## Two selectors lead to the same materializer

| RPC | Registration call | RPC callback | Outer future poll |
| --- | --- | --- | --- |
| `eth_getBlockByHash` | `0x2a06103 -> 0x2d02e80` | `0x2dd6320` through slot `0x6450980` | `0x2d04540` through slot `0x6450b60` |
| `eth_getBlockByNumber` | `0x2a06139 -> 0x2d02b00` | `0x2dd5580` through slot `0x64508c0` | `0x2d058b0` through slot `0x6450b80` |

The two callback futures preserve the low bit of their decoded Boolean at `0x2d048da` and `0x2d05bc2`. The hash future resolves its poll slot `0x6445618` to `0x2a23350`. At `0x2a236b5` it calls `0x2698b20` with the decoded hash. A present mapping returns tag 1 and a payload in `rdx`; the caller passes that payload with selector tag 5 to materializer `0x2a0b330` and preserves the Boolean at materializer state offset `+0x118`. The number future resolves slot `0x6445688` to `0x2a24880`. It passes the decoded number or block-tag selector directly to `0x2a0b330` and copies its Boolean into the same offset. The specified scope is the populated branch.

## Block ownership and view projection

1. The shared materializer stores the transaction-view Boolean at `+0x12b`. It invokes block archive adapter `0x2a0bf50`, which calls `0x2a191e0` at `0x2a0c08e`. This is the block reader previously identified from its `BlockReader::block` location. After the future resolves, the archive adapter copies its owned result payload before releasing the temporary block reader at `0x2a0c151`.
2. The materializer moves the resolved block payload into an intermediate. The healthy continuation copies a `0x378`-byte intermediate to `[rsp+0xcd8]`. It runs a per-element release over an auxiliary 40-byte array before releasing that allocation and processing other auxiliary lists. The main block intermediate, including its separate transaction array, is then handed to `0x1720370` through RELA slot `0x64e2258` at `0x2a0b784`. The saved Boolean is the third argument. After successful projection, the materializer moves `0x3c0` bytes into the caller's result.
3. At `0x17206a5`, the projector retains a common 0x300-byte header-sized region before branching on the saved Boolean at `0x1720713`. With zero, it allocates space for 32 bytes per transaction, walks the original 0x150-byte records in order, obtains the 32-byte hashes through `0x1756f50`, and copies each hash into the new vector. It sets the result union to tag 1 at `0x1720c85`. This branch later releases the original 0x150-byte entries in a loop at `0x1721140` and releases their allocation.
4. With a nonzero Boolean, the projector allocates space for 0x230 bytes per transaction. Each healthy input entry goes through the full transaction projection at `0x1720bf7`. The loop writes its 0x230-byte result into the new array and advances the source by 0x150 bytes at `0x17208c0`–`0x17208fc`. It drops remaining source ownership via `0x1719750` at `0x1720e8e` and sets result union tag 0 at `0x1720ead`. The two branches rejoin the common success assembly at `0x1720ebc`. Both carry the chosen vector in the final block, independently of the original source array.
5. Both RPC callbacks call `0x22d0ca0` to build the response. Its envelope writer reaches `0x299e250` for a populated block, which emits the block hash and common fields and passes the transaction union at block offset `+0x370` to `0x25a4460` under the JSON key `transactions`. Union tag 1 dispatches to a 32-byte hash-array writer (`0x25383b0`), and tag 0 dispatches to the array writer for 0x230-byte transaction objects (`0x255bc60`). This last check binds the inferred meanings of the two native views to the wire response.

For a healthy block with two distinct transactions, either selector resolving that block carries the same common header. A false flag serializes two hashes in input order. A true flag serializes the two projected transaction objects in input order. The per-transaction array allocations differ in the native projection: 64 bytes for the two hashes and 1,120 bytes for the two objects. This example follows the selected instruction arithmetic without executing a captured node.

## Results and limits

The verifier checks 18 selected unwind extents, seven relative relocations, 44 instruction windows and four data windows. Four mutation controls independently alter the hash-resolution instruction, the projection branch, the serializer dispatch and the transaction field name. The packet addresses successful archive-read and output object lifetime. Broader archive ingestion, exact allocator equivalence, signed consensus block storage, unselected transaction variants and malformed or missing selector behavior remain separate work.
