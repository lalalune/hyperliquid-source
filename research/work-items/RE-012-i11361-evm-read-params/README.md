# RE-012 #11361: parameters of the 11 `/evm` methods that read blocks and transactions

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: which parameters do the 11 methods in the table take, what do they receive, and what does #115
  reply when it refuses them?
- Claim status: observation for `vectors.json` and `observations.txt`, within the limits below.
- Scope excluded: what the methods answer, `eth_call`, `eth_estimateGas`, `eth_feeHistory`, `eth_getLogs`,
  `eth_sendRawTransaction`, WebSocket, progress gates. No byte window is registered.

## Method

`verify.py` interprets #115 from the POST `/evm` handler `0x2e3cb60` with the request text, through the closure
of the method and its parameter reader, as [the state replies](../RE-012-i11361-evm-state-replies/README.md) do.
A refusal gives the whole reply. If the parameters are accepted, the poll of the method is entered with them in
its state; the script stops there and reads them. `vectors.json` has 873 rows: method, parameters, and the
reply or what the method received.

| Method | Closure | Poll | Parameters |
|---|---|---|---|
| `eth_getBlockByNumber` | `0x2d038e0` | `0x2a24880` | `number`, `full` |
| `eth_getBlockByHash` | `0x2d03830` | `0x2a23350` | `hash`, `full` |
| `eth_getBlockReceipts` | `0x2d03410` | `0x2a238e0` | `block_id` or `blockId` |
| `eth_getBlockTransactionCountByNumber` | `0x2d03360` | `0x2a29310` | `number` |
| `eth_getBlockTransactionCountByHash` | `0x2d03990` | `0x2a28c80` | `hash` |
| `eth_getTransactionByBlockNumberAndIndex` | `0x2d034c0` | `0x2a29d30` | `number`, `index` |
| `eth_getTransactionByBlockHashAndIndex` | `0x2d03620` | `0x2a29760` | `hash`, `index` |
| `eth_getTransactionByHash` | `0x2d03780` | `0x2a267a0` | `hash` |
| `eth_getTransactionReceipt` | `0x2d03570` | `0x2a26d40` | `hash` |
| `eth_getSystemTxsByBlockNumber` | `0x2d036d0` | `0x2a288e0` | `number` |
| `eth_getSystemTxsByBlockHash` | `0x2d03af0` | `0x2a28300` | `hash` |

## Observations

1. **`full` cannot be left out**, in an array either: `["0x1"]` is refused with `No more params`.
2. **Surplus elements of an array are not looked at.** `["0x1234",true,1]` is accepted.
3. Every refusal is `-32602 Invalid params` with the text of the decoder as `data`.
4. A block number in an array is refused without a position (`hex string without 0x prefix`), in an object with
   one. Hashes, indices and the block of `eth_getBlockReceipts` have a position in both.
5. The names of blocks are read without regard to case, and so is `0X` (`0x143e0e0`). An index is not:
   `"0X1"` is read as a decimal number and refused (`0x26e65fe`).
6. An index is a number, a decimal text or a text with `0x`. A sign `+` is accepted in both texts.
7. A hash can be an array of 32 numbers, also inside the EIP-1898 object. A 33rd element that is not a byte is
   passed over; one that is a byte makes `invalid length 33`.

## Result for `hl-node`

The old readers differed in 605 of the 873 rows. In 569 both refuse, with another text. In 34 `hl-node` refused what
#115 accepts (surplus elements, a hash as an array). In 2 it accepted what #115 refuses (`full` left out). The
readers are now in `src/hl-node/src/http_server/state_params.rs`; seven hand-written visitors in
`evm_rpc_views.rs` are gone.

The test `the_block_and_transaction_reads_take_the_parameters_node115_takes` sends every row to `hl-node` over
loopback HTTP. It compares whole refusals, and for accepted rows what the reader gives to the method.

## Limits

- The polls are not interpreted here; their answers are in the packets of the blocks and receipts.
- The separate server in `src/evm-rpc` still refuses without `data`, and still takes `full` as optional.
- The place of `full` in the state of the two polls is found by comparing `true` with `false`: one byte differs.

## Checks

```sh
p=research/work-items/RE-012-i11361-evm-read-params
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib read_params
bash $p/controls.sh
```

`verify.py` changes the target in five places and sees another result each time. `controls.sh` makes six faults
in the Rust code; the test rejects each ([offline.log](offline.log)).
