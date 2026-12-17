# RE-011 · JSON readers of the EVM wire records (#3906, #3918)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The `serde_json` string-reader copies of record decoders whose MessagePack
copies are matched in `RE-011-alt-evm-decoders`.

## Observations

| Function | Bytes | Raw-equal | Reader |
|---|---:|---:|---|
| 0x1e856b0 | 9,295 | 8,501 | `TxEip7702Wire` |
| 0x1e90570 | 6,317 | 5,921 | `BlockBodyWire` |
| 0x1e6cb10 | 6,306 | 5,820 | `L1ToEvmErc20Transfer` |
| 0x1ee3ee0 | 4,773 | 4,358 | `BuildBlockContext` |
| 0x1e8b2f0 | 4,036 | 3,701 | `SealedBlockWire` |
| 0x1e9d640 | 3,017 | 2,718 | `SealedHeaderWire` |
| 0x1d9d150 | 249 | 230 | drop of `Result<Vec<Header>, serde_json::Error>` |
| 0x1db8a70 | 100 | 84 | drop of `Result<TxLegacyWire, serde_json::Error>` |

Every byte outside the recorded relocation fields is equal, 34,093 bytes in 8
complete unwind ranges. The relocation fields are not filled in: the count of
raw-equal bytes is what the unlinked object happens to share with the target.

* The readers are instances for `serde_json::de::StrRead`.
* `TxEip7702Wire` needs the 128-bit conversion of alloy-serde `quantity`
  (`try_into` on the ruint integer, one 16-byte load). A conversion that joins
  two limbs gives 9,301 bytes: the sequence reader then keeps calls to the field
  wrapper that the target inlines.
* `BlockBodyWire` matches only in the `wire-only` configuration. With the
  node-side records in the same crate the drop of the transaction list stays
  out of line and the function is 6,141 bytes.

## Inferences and limits

* Type and field names are the serde names in #115. The Rust paths, and the
  payload types named in the two drop labels, are the harness's own. Other
  types of the same layout give the same drop code.
* Call targets are checked to be function starts, constants by content and
  jump tables by arm. Which function each call reaches is not checked.
* ruint is compiled from the vendored source through a reduced manifest
  (`harness/ruint/Cargo.toml`) because its optional dependencies are not all
  vendored.
* Other functions matched by the same builds belong to other work lists and are
  not registered here.

## Replay (Linux x86-64 host)

```sh
P=research/work-items/RE-011-node115-evm-json-readers
python3 $P/replay.py --build work/evm-json
python3 $P/replay.py --verify --rebuild work/evm-json
python3 -m unittest tests.test_alt_state_decoders_115.EvmJsonReaders
```

`offline.log` holds the compiler version, two clean builds and the comparison.
