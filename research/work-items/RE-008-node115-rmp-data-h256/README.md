# rmp_serde H256 data field writer (#115)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read, never executed. Found on the abci-p03 part list (#3923). The function is a published-crate
generic (rmp-serde 1.3.0 with impl-serde 0.4.0), so it is registered as component `foundation`, dependency
`vendored-crates`, like its registered siblings `node115-i3929-spw1-*`.

## Result

`harness/` (rustc 1.95.0, opt-level 3, thin LTO, 16 codegen units, overflow checks; serde 1.0.228, rmp-serde 1.3.0,
rmp 0.8.14, primitive-types 0.12.2 with impl-serde 0.4.0, tikv-jemallocator 0.6.0 from the local cargo registry) builds
`Compound::serialize_field` for the H256 `data` of an adjacently tagged enum. It has the length of the #115 FDE
`0x4e0fc50..0x4e0fd05` (181 B) and all bytes outside its relocation fields are equal; `verify.py` binds every field
(`offline.log`). One new window is claimed.

## Observed

- The only caller is the response enum writer `0x4d8fcd0` (adjacently tagged `type`/`data`), at the
  `governanceProposal` variant. The key `data` (4 B) is folded into the helper; the value is written with
  impl-serde `to_hex_raw` into a zeroed 0x42-byte buffer for 0x20 bytes, then `write_str`.
- The two H160 `data` helpers of the sibling enum (`0x4e0f970`, `0x4e0fa80`) are already registered by others.

## Inferred, not proven

- The harness enum (`Resp`) only needs one variant holding H256 to get a single-caller helper with the key folded in;
  the other variants and their data types are placeholders, not the node types. Only this helper is claimed, not the
  enum writer.

## Replay

```sh
python3 -B research/work-items/RE-008-node115-rmp-data-h256/verify.py
python3 -B research/work-items/RE-008-node115-rmp-data-h256/verify.py --two-builds
python3 tools/run_tests.py --only tests/test_rmp_data_h256_115.py
```

The build needs the crates above in the local cargo registry (`cargo fetch` in `harness/` once). No gate changes.
