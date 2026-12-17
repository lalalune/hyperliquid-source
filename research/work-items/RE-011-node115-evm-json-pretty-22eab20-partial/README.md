# RE-011 PARTIAL: evm JSON pretty serializers 0x22eab20 and 0x22ea830 (#3918)

Status: **partial, localizes, no byte match, no window registered.** Both target functions are
still unwindowed (checked against `research/byte-windows/*.json`). Gate unchanged.

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations (from `offline.log`)

| target | FDE size | built size | direct calls (target/built) | shape diff lines | callers |
|---|---:|---:|---|---:|---|
| `0x22eab20` | 453 | 439 | 8 / 8 | 6 | `0x25aadef` |
| `0x22ea830` | 746 | 722 | 14 / 14 | 9 | `0x25a5d0f`, `0x25a7a84`, `0x25a7c23` |

Shape diff = capstone listings with call/jump targets and RIP displacements masked (`verify.py shape`).

- `0x22eab20` writes the keys `wei` (3 bytes, `.rodata 0x5ead56`) and `user` (4 bytes, `0x459fa4`).
  The value calls are `0x29fed00` (registered as the ruint 1.18.0 `Uint` Serialize) and `0x298b150`
  (an unregistered 20-byte hex serializer: `0x7830` prefix, `0123456789abcdef` table, CPU-feature check).
- `0x22ea830` writes `token`, `system_address`, `contract`, `wei`, `user` and calls the registered
  `serialize_field` adapter `0x2339440`, whose 16-byte key is `send_to_evm_data`.
- Both call `0x26077c0` (`Compound::serialize_key`, registered), `0x232b070`
  (`PrettyFormatter::end_object`, registered) and `0x231e050` (registered reserve helper).
- The only remaining difference in both builds is the struct end path. The target inlines
  `SerializeStruct::end`/`SerializeMap::end` (state check `cmp byte [rsp+1],0`) and then calls
  `end_object` `0x232b070`. The build calls one out-of-line `SerializeStruct::end` (`mov rdi, rsp`).
- LLVM inline remarks for the harness (`verify.py --remarks`): `end_object` is inlined into
  `SerializeMap::end` with the last-call bonus (cost -14605/-14800), which makes `SerializeStruct::end`
  cost 400. That is above the 325 threshold at the Native call site and above the cold-site threshold 45
  at the Erc20 call site, so it stays out of line.
- Negative controls: codegen-units# inlines both serializers into their callers (no separate function).
  codegen-units=16 gives 115 diff lines for Native (end path plus `end_object` inlined) and 9 for Erc20.

## Inferences

- `0x22eab20` is serde-derived `Serialize for L1ToEvmNative { wei: U256, user: H160 }` and
  `0x22ea830` is `L1ToEvmErc20 { token, system_address, contract, wei, user, send_to_evm_data }`,
  monomorphised for `serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>` with serde 1.0.229 and
  serde_json 1.0.154 features `raw_value` and `unbounded_depth`. The field names match the MessagePack
  serializers of the same types that are already registered (RE-011 l1-to-evm packets).
- The target field offsets (wei +0x0, token +0x20, send_to_evm_data +0x28..+0x80, addresses from +0x80)
  fit rustc field reordering only when `send_to_evm_data` has no niche. The harness therefore uses an
  0x58-byte niche-free stand-in.
- The `unreachable!()` branch after `serialize_key` is the `Compound::RawValue` arm, so `raw_value` is on.
- `serialize_key` stays out of line only when `format_escaped_str_contents` has a second user
  (`collect_str`). The harness adds one.

## Unknowns

- Which call graph or CGU makes `end_object` stay out of line in #115 while `SerializeMap::end` and
  `SerializeStruct::end` are inlined. `end_object` has 21 direct callers in #115, all in
  `0x22a2851..0x2336f67`.
- The real types behind `0x298b150` (address) and `send_to_evm_data`. The harness uses stand-ins
  (`harness/prims`). Those stand-ins only supply call targets. They are not claimed as reconstructions.

## Reproduce (offline, vendored crates)

```
python3 -B research/work-items/RE-011-node115-evm-json-pretty-22eab20-partial/verify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-json-pretty-22eab20-partial/verify.py --remarks
python3 -B research/work-items/RE-011-node115-evm-json-pretty-22eab20-partial/verify.py --cgu 16
python3 -B -m unittest tests.test_evm_json_pretty_22eab20_115
```

`harness/` is MIT. It builds with `cargo +1.95.0 --offline --locked` from `src/node-runtime/vendor`.
Its filler structs only reproduce the caller counts that the inliner sees.
