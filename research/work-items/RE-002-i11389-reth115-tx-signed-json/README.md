# RE-002 #11389 · reth115 TransactionSigned pretty-JSON writer (0x2336270)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. One window: FDE 0x2336270..0x2336402 (402 bytes). Credit: component `evm`,
dependency `vendored-crates` (derived serde code of a reth-style type). No gate change.

## Observations

- 0x2336270 writes a two-field struct with the serde_json `PrettyFormatter`: key `signature`
  through the out-of-line `serialize_field` 0x25b61e0 with the value at `+0xe0`, then key
  `transaction` (serialize_key 0x26077c0, `": "`) and the value at `+0x0` through 0x2334200.
  Callers: 0x25bb42f inside the registered pretty `serialize_entry<str, Vec<_>>` window
  0x25bb280, and 0x2527534 (in the unregistered FDE 0x2526e20).
- The chain above it is the registered EVM block writer 0x22eb100
  ([RE-011-node115-evm-reth115-json-22eb100](../RE-011-node115-evm-reth115-json-22eb100/), keys `Reth115`,
  `header`, `body`). Its callees 0x2336090 (keys `hash`, `header`; Header writer 0x22db3b0 at `+0x0`,
  hash at `+0x300`) and 0x23322f0 (keys `transactions`, `ommers`, `withdrawals`) give the shapes of
  reth `SealedHeader` and `BlockBody`; `transactions` is written by 0x25bb280, which calls 0x2336270.
- 0x2334200 (6536 bytes, called only from 0x2336270) writes an externally tagged enum with the
  variant names `Legacy`, `Eip2930`, `Eip1559`, `Eip4844`, `Eip7702` and the Alloy transaction field
  keys, with every transaction body inlined.
- The part list labelled 0x2336270, 0x2336090 and 0x23322f0 "tokio-native-tls MidHandshake"
  (address neighbourhood). Those labels are wrong.

## Reconstruction

The packet is the harness of
[RE-002-node115-deps-wave-alloy-serde](../RE-002-node115-deps-wave-alloy-serde/) (vendored Alloy 2.1.1,
serde 1.0.229, serde_json 1.0.157) with three additions:

- crate [rethp](rethp/src/lib.rs): `Transaction` (five Alloy transaction variants, plain derive),
  `TransactionSigned` (hash `OnceLock<B256>` with `serde(skip)`, then `signature`, `transaction`),
  `BlockBody`, `SealedHeader`, `SealedBlock` and `EvmBlock::Reth115`, all with derived `Serialize`;
- [src/reth115.rs](src/reth115.rs): one root, `serde_json::to_vec_pretty(&EvmBlock)`;
- feature `notx`, which removes the generic pack/json roots of the five Alloy transaction types and of
  the `wrapped` envelope list from `src/cases.rs`.

[build.sh](build.sh) builds at 3 codegen units with `notx` (`all3`) and without it (`ctl3`, control).
[census.py](census.py) applies the parent census (relocation masks, location proof, comparison) to
the one FDE and treats `rethp` symbols as owned. [nearmiss.sh](nearmiss.sh) prints the normalised
instruction diff used for the negative results.

| FDE | Function | Build | Bytes | Four-byte relocation fields | Raw equal | Equal outside fields |
|---|---|---|---:|---:|---:|---:|
| 0x2336270 | `Serialize for rethp::TransactionSigned` | all3 | 402 | 14 | 348 | 346/346 |

Two fresh builds give identical selections. Control: `ctl3` gives no qualifying body (its writer is
399 bytes). Commands and outputs: [offline.log](offline.log).

## Inferences and limits

- The field set, field order, the skipped hash and the payload types follow the reth 1.1.5
  `TransactionSigned` and `Transaction` definitions as far as the keys and offsets in #115 show; `rethp`
  is a model crate written for this packet, not reth source. The window proves the compiled writer,
  not the crate the type lives in.
- Settings tried by trial builds that are not part of this log: with the types in the harness crate
  (3 codegen units without `notx`, 5 codegen units with `notx`) the writer differed by one instruction
  (`inc qword [r14+0x10]` against `inc rax; mov [r14+0x10], rax`). The control `ctl3` (in the log:
  types in `rethp`, no `notx`) also gives a 399-byte writer. The recipe needs both the separate crate
  and `notx`; which of the two removes that instruction difference is not isolated.
- Not reproduced (negative results in offline.log, no window claimed):
  0x2334200 `Transaction` writer: ours 6543 bytes, one call site differs. #115 keeps
  `serialize_field("authorizationList")` 0x2338bf0 as a tail call into `serialize_entry` 0x25b9220;
  ours inlines that entry and passes the `Vec` as `(ptr, len)`.
  0x2336090 `SealedHeader` writer: #115 inlines the `hash` field; ours calls it (402 against 470 bytes).
  0x23322f0 `BlockBody` writer: #115 calls all three `serialize_entry` helpers; ours inlines one
  (471 against 319 bytes). Trial builds at 2 to 8 codegen units with and without `notx` gave no
  better body (not logged here).
- Relocation fields are masked and their destinations are not claimed.

## Reproduce

~~~sh
p=research/work-items/RE-002-i11389-reth115-tx-signed-json
bash $p/build.sh work/a && bash $p/build.sh work/b
python3 $p/census.py --write work/a work/b
python3 $p/census.py --control work/a
python3 $p/census.py
python3 tests/test_reth115_tx_signed_json_115.py
~~~
