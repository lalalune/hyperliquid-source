# AbciContext MessagePack writer (#115, abci)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read, never executed. Component `abci` (#3923), from the abci-p03 part list.

## Result

`harness/` (rustc 1.95.0, opt-level 3, thin LTO, 16 codegen units, overflow checks; serde 1.0.228, rmp-serde 1.3.0,
rmp 0.8.14, chrono 0.4.46, tikv-jemallocator 0.6.0 from the local cargo registry) builds
`<AbciContext as Serialize>::serialize` for `rmp_serde::Serializer<&mut Vec<u8>>`. It has the length of the #115 FDE
`0x4d93030..0x4d933b5` (901 B) and 777 of 777 bytes outside its 31 relocation fields are equal. `verify.py` binds every
field (`offline.log`). `--two-builds` rebuilds and finds 1,457 named functions identical. One new window is claimed.

## Observed

- The writer emits a 13-entry map (named) or array (compact), chosen at run time from byte `+0xb` of the serializer.
- Field order and offsets: `hardfork_height` +0x10, `hardfork` {`version`, `round`} +0x18, `height` +0x28,
  `tx_index` Option<u64> +0x0, `round` +0x30, `time` +0x60 and `prev_time` +0x6c (12-byte chrono NaiveDateTime),
  `next_oid` +0x38, `next_lid` +0x40, `next_twap_id` +0x48, `system_nonce` +0x50, `use_system_nonce` bool +0x78,
  `mac` +0x58. The JSON twin `0x4d92d00` (already registered, `node115-fp-ser4-abci-4d92d00`) writes the same keys.
- These callees have bodies equal to harness functions (already registered by others; no credit here): `0x4e0bdb0`
  (field `hardfork`), `0x4e0da40` (NaiveDateTime field, via `collect_str`), `0x4e0dd00` and `0x4e0b920` (u64 fields),
  `0x4e0cab0` (`system_nonce` with its key folded in), `0x52f0080` (`serialize_none`).
- Callees accepted on the `identified_callees` list in `targets.json`, each with its reason: rmp
  `write_map_len`, `write_array_len`, `write_str`, `write_uint` (the #115 instances inline their byte writer
  differently from the harness instances; all four #115 bodies are registered by other packets), and the bool field
  helper `0x4e0f0d0` (the #115 copy inlines rmp `write_marker`, the harness copy calls it). Deeper in the bound chain,
  jemalloc entry points and chrono `NaiveTime` Debug (`0x162a760`, chrono 0.4.38 in #115, only 0.4.46 cached here)
  are also identified, not compiled equal.

## Inferred, not proven

- The harness gets the #115 inlining pattern (first u64 fields inline, later ones through out-of-line helpers) only
  with extra driver fields: `HardforkHolder` gives the `hardfork` field helper a second caller (in #115 it has two:
  `0x4d6d890` and this writer), and its three bool fields give the bool helper several callers. `system_nonce` is a
  newtype `SystemNonce(u64)` so that it gets its own single-caller helper, as `0x4e0cab0` is in #115. The real node
  type names for `Round`, `SystemNonce` and the u64 fields are not known; the bytes fix layout and call shape only.

## Replay

```sh
python3 -B research/work-items/RE-008-node115-abci-context-rmp/verify.py
python3 -B research/work-items/RE-008-node115-abci-context-rmp/verify.py --two-builds
python3 tools/run_tests.py --only tests/test_abci_context_rmp_115.py
```

The build needs the crates above in the local cargo registry (`cargo fetch` in `harness/` once). No gate changes.
