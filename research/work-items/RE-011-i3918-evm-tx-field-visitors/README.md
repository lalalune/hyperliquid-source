# RE-011: HyperEVM transaction wire serde field-identifier visitors (`#3918`)

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which first-party source reproduces all 10 remaining uncovered `proved-owner` EVM transaction
field-identifier visitor FDEs in `RE-011-i3918-evm-owned-inventory` (`0x444*` and `0x5ae*`, `6,948 B` total)?

Each of the 5 Ethereum transaction wire structs (`TxLegacyWire`, `TxEip2930Wire`, `TxEip1559Wire`,
`TxEip4844Wire`, `TxEip7702Wire`) emits a serde `FieldVisitor` (`visit_str` for Legacy/EIP-2930, `visit_bytes`
for EIP-1559/EIP-4844/EIP-7702) returning `Result<Field, rmp_serde::decode::Error>`. One copy (`0x22dc*`) was
registered in `fp-storage.json`; the two remaining copies (`0x444*` and `0x5ae*`, all 10 marked `proved-owner`
in `RE-011-i3918-evm-owned-inventory`) were uncovered.

| FDE | Visitor | Bytes | Raw equal | Reloc (jump table) | JT entries | Other diffs |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| `0x4440c80..0x4440d7a` | `TxLegacyWire` `visit_str` | 250 | 246 | `0x7cc2e4` | 7 | 0 |
| `0x5ae1eb0..0x5ae1faa` | `TxLegacyWire` `visit_str` | 250 | 246 | `0x93c7ac` | 7 | 0 |
| `0x4441c40..0x4441d64` | `TxEip2930Wire` `visit_str` | 292 | 288 | `0x7cc428` | 9 | 0 |
| `0x5ae2550..0x5ae2674` | `TxEip2930Wire` `visit_str` | 292 | 288 | `0x93c860` | 9 | 0 |
| `0x4441640..0x444195e` | `TxEip1559Wire` `visit_bytes` | 798 | 794 | `0x7cc344` | 19 | 0 |
| `0x5ae20c0..0x5ae23de` | `TxEip1559Wire` `visit_bytes` | 798 | 794 | `0x93c7c8` | 19 | 0 |
| `0x4441ea0..0x4442328` | `TxEip4844Wire` `visit_bytes` | 1,160 | 1,156 | `0x7cc470` | 19 | 0 |
| `0x5ae2680..0x5ae2b08` | `TxEip4844Wire` `visit_bytes` | 1,160 | 1,156 | `0x93c884` | 19 | 0 |
| `0x44426d0..0x4442a9e` | `TxEip7702Wire` `visit_bytes` | 974 | 970 | `0x7cc554` | 19 | 0 |
| `0x5ae2ce0..0x5ae30ae` | `TxEip7702Wire` `visit_bytes` | 974 | 970 | `0x93c91c` | 19 | 0 |
| **Total (10 FDEs)** | **5 transaction types x 2 CGU copies** | **6,948** | **6,908** | **10 PC32 relocs** | **146** | **0** |

## Observed in the target

- All 10 FDEs are leaf functions with 0 external calls and exactly 1 `R_X86_64_PC32` relocation at offset `+0x14`
  pointing to a `.rodata` length-indexed jump table.
- All 10 return via `sret` (`rdi -> rax`), writing `Ok` discriminant `9` at `[rax+0x0]` and the `u8` field
  discriminant at `[rax+0x1]`, matching `Result<Field, rmp_serde::decode::Error>`.
- Every transaction wire type accepts Ethereum camelCase JSON/MessagePack field names, maps both `"gas"` and
  `"gasLimit"` to the gas-limit field, and maps any unknown key to the trailing `Ignore` variant.
- Each pair (`0x444*` vs `0x5ae*`) is bit-for-bit identical outside the 4-byte jump-table PC32 displacement, and
  both `.rodata` jump tables contain identical relative branch offsets into the function body.

## Build and verification

`rustc +1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `#![forbid(unsafe_code)]`, zero
external crates (`Cargo.lock` contains no `registry+` entries).

```bash
python3 -B -O research/work-items/RE-011-i3918-evm-tx-field-visitors/verify.py --rebuild
python3 -B -O -m unittest tests.test_evm_i3918_tx_field_visitors_115
```

## Checks and limits

- Complete `.eh_frame` FDEs for all 10 targets (`6,948 B`, `6,908` raw-equal, `0` non-relocation differences).
- All 10 `.rodata` jump tables (`146` 32-bit relative entries = `584 B`) verified 1-to-1 against the compiled
  object `.rela.rodata` target offsets.
- 47 executed behavioral test vectors (41 string cases covering all canonical names, `"gasLimit"` alias,
  case/single-byte near misses, and boundary lengths `0..23` + 6 non-UTF-8 byte slices) match an independent Python
  model. Only the clean-room reconstruction is executed; no Node #115 code is executed.
- 10 negative controls are all rejected.
- `RmpErr` models only the ABI layout (9 variants, 1-byte tag, >16-byte payload) needed by the `Ok`-only return
  paths; no error path exists in these visitors.
