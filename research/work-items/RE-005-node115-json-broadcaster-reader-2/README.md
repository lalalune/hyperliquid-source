# RE-005 · Second JSON DelayedActionBroadcaster reader (0x22ec630)

- Component: action-wire (serde_json generic body over the node enum, so the window carries `dependency: vendored-crates`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

It was on the abci-p01 part list by address proximity only; its caller makes it action-wire code.

## Result

One complete .eh_frame FDE [0x22ec630, 0x22ec9a7), 887 B: all 815 bytes outside 18 four-byte relocation fields are equal
(`offline.log`). Every relocation destination is decoded and recorded in `records.json`. The three panic `Location` records it
references differ only in the file path length (#115 `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/...`, here the
vendored path of this repository); line and column are equal.

## Observations

- Two direct calls from the JSON DelayedAction reader 0x1f5ab90 (at 0x1f5b2ff and 0x1f5ba5f), which
  [RE-010-node115-agy-wire-delayed-action](../RE-010-node115-agy-wire-delayed-action/) already reproduces. This window is its
  `broadcaster` field reader. The twin 0x3c13190 (910 B) is the reader of the other JSON band
  ([RE-005-node115-json-broadcaster-reader](../RE-005-node115-json-broadcaster-reader/)).
- Externally tagged enum `DelayedActionBroadcaster { Evm(EvmTxHash), Broadcaster(Broadcaster) }`, variant names at 0x5eac0a.
  A bare string goes through `UnitVariantAccess::variant_seed` (0x1e22c50) and `invalid_type(UnitVariant)`; an object through
  `VariantAccess::variant_seed` (0x1def2b0).
- The `Broadcaster` payload is read by 0x1e3e180, the same 20-byte hex reader that the `user` field of 0x1f5ab90 calls (at
  0x1f5b1ec and 0x1f5b414): one Address type for both. The `Evm` payload is read by 0x298e150 (1710 B).
- Unlike 0x3c13190, the decoded value stays in a stack slot ([rsp+0x28]) and the cleanup pad passes its address to the serde_json
  `Error` drop glue 0x23095a0.

## What decided the match

`driver.rs` is the RE-010 JSON driver with three changes:

1. `Broadcaster(Address)` uses the same `Address` type as `user`, and `Evm` holds `EvmTxHash(FixedBytes<32>)` (the repository
   model from RE-011-alt-evm-decoders).
2. `EvmTxHash` is declared in its own module, so its reader is compiled in another codegen unit than the broadcaster reader.
3. `keep_err_drop` takes the address of `drop_in_place::<serde_json::Error>`, so LLVM keeps passing that drop a pointer.

Changes 2 and 3 are build devices that set the codegen-unit split and argument promotion, not claims about the node source.
The `--controls` run in `offline.log` undoes each one, and each loses the window.
The same build still reproduces 0x1f5ab90 (6064 B,
5504/5504 non-relocation bytes, `control.log`); that window is registered by RE-010 and gets no credit here.

## Unknowns

- The callees are models of this repository: the FixedBytes reader here is not compared with 0x298e150, nor the Address reader with
  0x1e3e180. They get no credit.
- Names of the wrapper types come from the earlier models.

## Reproduce

Python 3.12, rustc and cargo 1.95.0, from the repository root (the first build makes the RE-010 dependency directory):

```sh
p=research/work-items/RE-005-node115-json-broadcaster-reader-2
HL_AGY_DEPS=work/agy-deps python3 -B $p/verify.py --build
HL_AGY_DEPS=work/agy-deps python3 -B $p/verify.py --controls
python3 -B $p/parent.py work/agy-deps
python3 tools/run_tests.py --only tests/test_json_broadcaster_reader_2_115.py
```
