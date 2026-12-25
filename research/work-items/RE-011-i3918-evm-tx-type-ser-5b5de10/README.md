# RE-011 #3918 · EVM `EvmTxType` compact JSON serializer (`0x5b5de10..0x5b5dfde`)

Linux x86-64 Node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary

Independently authored MIT Rust (`#![forbid(unsafe_code)]`) reconstruction of
the complete `.eh_frame` `.text` FDE at `0x5b5de10..0x5b5dfde` (`462 B`):
`<EvmTxType as serde_core::ser::Serialize>::serialize` for compact JSON into
`&mut Vec<u8>` (`serde_json = 1.0.157`, `serde = 1.0.229`, `rustc 1.95.0`,
`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 64`).

## Observations

- Five unit variants dispatched through the 5-entry `.rodata` PC-relative jump
  table at `0x93e1c0`:
  - `0` -> `0x5b5de24` -> `"Legacy"` (`0x93e384`, len 6)
  - `1` -> `0x5b5decc` -> `"Eip2930"` (`0x93e38d`, len 7)
  - `2` -> `0x5b5de7c` -> `"Eip1559"` (`0x93e394`, len 7)
  - `3` -> `0x5b5dea4` -> `"Eip4844"` (`0x93e39b`, len 7)
  - `4` -> `0x5b5de54` -> `"Eip7702"` (`0x93e3a2`, len 7)
- Calls two registered Node #115 helpers:
  - `0x50a3510` (`node115-conc-w17-50a3510`, `serde_json::ser::format_escaped_str_contents`)
  - `0x5963a10` (`node115-coll-w12-5963a10`, `alloc::raw_vec::RawVecInner::reserve::do_reserve_and_handle`, 6 sites)
- Comparison: **`462 / 462 B`**, **`410 / 462 B` raw-equal**, **`13` ELF-extracted
  relocations** (`6` PC32 `.rodata` + `7` PLT32 calls, all `width: 4`, integer `kind`),
  **`0` non-relocation diffs**, deterministic double-build verified, source negative
  control (`EvmTxTypeControlRenamed`) and 6 byte-mutation controls rejected.

## Reproduce

```sh
p=research/work-items/RE-011-i3918-evm-tx-type-ser-5b5de10
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests/test_evm_i3918_tx_type_ser_5b5de10_115.py
```

No captured binary is executed. No gate changes are claimed.
