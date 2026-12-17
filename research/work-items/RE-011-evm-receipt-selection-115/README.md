# RE-011: select a transaction receipt and derive its per-transaction gas on node #115

- Component: EVM RPC and store
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source baseline: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`
- Prior work: [EVM RPC registration inventory](../RE-011-node115-evm-rpc-closure/records.json) and [transaction-by-hash index miss](https://github.com/lalalune/hyperliquid-source/pull/8024)
- Coordinates: ELF link-time virtual addresses before load bias
- Scope: the populated receipt lookup and selected output fields for an indexed transaction. The labels receipt row, ordinal and block number below are inferred from their traced consumers.

## Reproduce

From the repository root with the pinned artifact:

```sh
python3 -B research/work-items/RE-011-evm-receipt-selection-115/verify.py
```

The verifier uses Python 3.14.7, the repository ELF and FDE parsers, and selected instruction windows captured with Capstone 5.0.7 in x86-64 mode. Relative relocations resolve object callbacks before any load bias is applied. It reads the binary as data.

## Locate the block and receipt row

- Registration at `0x2a06377` loads `eth_getTransactionReceipt` from `0x602535` and calls adapter `0x2d026a0`. The two callback entries at `0x64507d0` and `0x6450ae0` bind the method to `0x2dd52b0` and `0x2d09990`. The latter calls the receipt future through slot `0x64456f8`, which relocates to `0x2a26d40`.
- The receipt future calls the existing hash-index helper `0x2698760` at `0x2a2712c`. Tag 1 copies the two locator words at `[rsp+0x768]` into the future at `+0x1a8` and `+0x1b0`. The first word moves to block-reader argument `+0x28` at `0x2a27243`. The call at `0x2a27285` reaches `0x2a191e0`, which reads that word and constructs an operation using the `BlockReader::block` source string. The second word is loaded as the ordinal at `0x2a275f8`.
- The primary array uses a `0x150`-byte stride. At `0x2a276c0` the code uses the lesser of ordinal and array length to advance across earlier elements. At `0x2a276fa` it checks the ordinal again and takes the selected element only for `ordinal < length`. It carries the selected element's first two words and a `0x140`-byte payload.
- A separate per-block list uses a 40-byte record. At `0x2a279cd`–`0x2a279db`, the caller passes `row_base + 40 * ordinal` to `0x2316480` when the ordinal is strictly below the list length. It passes a null source pointer otherwise. That helper puts `0x8000000000000000` in the result's first word for a null pointer, and the caller takes the absent branch at `0x2a279ec`. On the populated path the helper clones the leading part and preserves the qword from row `+0x18` and word from row `+0x20`.
- The hash-index miss takes `0x2a27849` before a block or row read. The absent row takes the separate cleanup from `0x2a279f6`, then rejoins the same absent-result path. The success path below uses the cloned row.

## Derive gas used and emit the locator

At `0x2a27c51` and `0x2a27c79`, the caller packs the second and first locator words at offsets `+0x40` and `+0x68` in the context passed to the assembler at `0x2a27cf5`. The RELA slot `0x64e2248` resolves the assembler to `0x171f7e0`. That call also receives the cloned 40-byte row and the base and length for the per-block list.

On the healthy assembler arm at `0x171f931`, the prior cumulative value is zero when the ordinal is zero. Otherwise the list walk advances by 40 until reaching the previous ordinal or exhausting the available rows. At `0x171f97d` it reads the last visited row's qword at `+0x18`. At `0x171f9ac`–`0x171f9b5`, it subtracts this value from the selected row's `+0x18` word and returns zero on unsigned borrow. The computed value is passed at `0x171f9fb` to builder `0x16c1830` as argument offset `+0xc0`. The builder reads that offset at `0x16c18eb` and writes it to the receipt object's `+0x1d0` at `0x16c3253`. The serializer's `gasUsed` field reads that offset at `0x299dd9b`.

The same builder sets present markers and stores the locator values at receipt offsets `+0x28` and `+0x38`. The output builder at `0x22d2a90` routes through envelope writer `0x260a740`, which emits `result` and calls receipt serializer `0x299db20` on the populated arm. That serializer passes the optional fields at receipt offsets `+0x20` and `+0x30` to the quantity field helper under the names `transactionIndex` and `blockNumber`. The same serializer has distinct `transactionHash` and `blockHash` fields.

For example, a locator of block 400 and ordinal 2 with cumulative row values 21,000, 48,000 and 65,000 selects the third row at `base+80`. It uses 48,000 as the prior value and emits per-transaction gas of 17,000. Ordinal zero starts from zero. Ordinal three for length three takes the out-of-bounds branch. These examples are projections of the selected static instructions.

## Results and limits

The manifest covers the comparison windows, verifier, log and this evidence note. The three comparison controls alter a row selection instruction, a gas calculation instruction and the transaction-index output name. The packet is selected static evidence. Persisted index formats, unselected receipt variants and `eth_getBlockReceipts` remain separate questions. No release or component gate changes.
