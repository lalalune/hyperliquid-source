# RE-011-node115-evm-block-writers

Serializers of the EVM block archive records of node #115 (serde_json and MessagePack), rebuilt from Rust source with the
recorded toolchain (rustc 1.95.0, opt-level 3, overflow checks, ThinLTO) and compared with #115.

| | windows | bytes |
|---|---|---|
| `evm` record writers | 11 | 6,326 |
| `foundation` / `vendored-crates` instances (const-hex, alloy-primitives, rmp-serde, serde_json) | 17 | 6,597 |
| total | 28 | 12,923 (11,927 raw-equal) |

All 28 are newly registered; the selection skips starts that are already covered (eleven more dependency instances of these builds were registered by other packets first). Per-window data: `census.json`;
commands and output: `offline.log`.

## Record writers (evm)
| start | bytes | record | serializer |
|---|---|---|---|
| 0x5af51a0 | 278 | ReadPrecompileInput | serde_json |
| 0x5af52c0 | 278 | ReadPrecompileInput | rmp_serde::to_vec (FallibleWriter) |
| 0x5af53e0 | 394 | ReadPrecompileInput | rmp_serde Serializer<Vec<u8>> |
| 0x5af5570 | 1,414 | ReadPrecompileResult | rmp_serde Serializer<Vec<u8>> |
| 0x5af5ee0 | 492 | ReadPrecompileResult | rmp_serde::to_vec (FallibleWriter) |
| 0x5af62f0 | 355 | BlockAndReceipts | serde_json |
| 0x5af6710 | 326 | SystemTx | serde_json |
| 0x5b5e940 | 290 | Receipt | serde_json |
| 0x22f2c20, 0x44da780, 0x5b051f0 | 833 each | SendToEvmData | rmp_serde Serializer<Vec<u8>> |

Recovered types (field order and names are in the #115 key strings and immediates):
```
struct BlockAndReceipts { block: EvmBlock, receipts: Vec<Receipt>, system_txs: Vec<SystemTx>,
    read_precompile_calls: L1Map<Address, Vec<(ReadPrecompileInput, ReadPrecompileResult)>>, highest_precompile_address: Option<Address> }
struct SystemTx { tx: Transaction, receipt: Option<Receipt>, from: Option<Address> }
struct Receipt { tx_type: TxType, success: bool, cumulative_gas_used: u64, logs: Vec<Log> }
struct ReadPrecompileInput { input: Bytes, gas_limit: u64 }
enum ReadPrecompileResult { Ok { gas_used: u64, bytes: Bytes }, OutOfGas, Error, UnexpectedError }
struct SendToEvmData { destination_recipient: B256, destination_chain_id: DestinationChainId(u32), gas_limit: u64, nonce: Nonce(u64), data: Bytes }
```

## What the build needed (observations)
- #115 hex-encodes `Bytes` with const-hex **1.14.0** (`encode_prefixed` into a `String`, 0x58603e0), not the stack buffer of
  const-hex 1.20. The harness uses the vendored alloy-primitives 1.7.3 with const-hex pinned to 1.14.0 in `Cargo.lock`.
- The by-reference MessagePack writer is `rmp_serde::to_vec`'s `FallibleWriter` (a byte store first tries
  `try_reserve` and returns an OutOfMemory io error), not a plain `&mut Vec<u8>`.
- The JSON writers in this region reload the Vec length after each `{`/`}` store. This happens when the record's
  `serialize` shares a codegen unit with `Vec::extend_from_slice` while `do_reserve_and_handle` is in another one. The
  harness therefore puts every record in its own module and is built twice, with `codegen-units` 4 and 10 for the
  `evm_ser` crate (`plan.json`).

## Stand-ins (not credited)
The harness also contains types that exist only to shape code generation: the wire types in `harness/w` (layout-sized
`EvmBlock`/`Transaction` conversions; the real conversions are not rebuilt here), the `*Peer` types (a second caller,
so that `serialize_field::<Bytes>` stays out of line as in #115), and the `fill*` modules (codegen-unit fillers).
`run.py` never credits a function whose name contains one of them (`stand_ins` in `plan.json`); `BodyWire`'s JSON writer
(0x5b5f190) matches but is not registered for that reason.

## Attribution
Record writers are credited to `evm` only when one of the record's own key names occurs in the #115 body (immediates) or
in the strings and callees it loads. Generic instances of const-hex, alloy-primitives, rmp-serde and serde_json are
registered as `foundation` with dependency `vendored-crates`.

## Not done (open)
SystemTx MessagePack writers (0x5af6460 684, 0x5af6860 840), BlockAndReceipts MessagePack (0x5af60d0 533; differs in the
argument registers of the map call), ReadPrecompileResult JSON 0x5af5b00 (982; matched with const-hex 1.20 builds only),
the EvmBlock wrapper (0x5af7a60, 0x22eb000, 0x4212b50; 253 each) and the L1ToEvm JSON writers.

## Reproduce
```
python3 research/work-items/RE-011-node115-evm-block-writers/run.py --build OUT
python3 research/work-items/RE-011-node115-evm-block-writers/run.py --verify --rebuild OUT/cgu-4/release/deps OUT/cgu-10/release/deps
python3 tools/run_tests.py --only tests/test_evm_block_writers_115.py
```
