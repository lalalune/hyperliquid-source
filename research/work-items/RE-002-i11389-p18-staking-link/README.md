# RE-002 #11389 p18: derived `<StakingLink as Serialize>::serialize` (abci), four node #115 FDEs

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Attribution: component `abci`. The type is the value of the `staking_link_tracker` / `user_to_staking_link2` map,
  already modelled in `src/node115-abci/src/state/state_maps.rs` (`StakingLink`); its parent map serializer 0x5363e30
  is registered by RE-009-i3923-abci-rmp-serde-wave9. The function owner table (RE-001) gives `lead / crate:rmp_serde`
  for these four by the callers-dependency rule; the code itself is a serde-derive impl of a first-party type.
- Result: four complete `.eh_frame` `.text` FDEs (3,172 bytes, 2,940 raw-equal) equal two compiled bodies in every byte
  outside 4-byte relocation fields. Relocation fields stay masked; none were filled from the target.
  Shard `research/byte-windows/fp-p18-abci-staking-link.json`, ids `node115-p18-staking-link-*`.

| FDE | bytes | raw-equal | compiled body |
| --- | ---: | ---: | --- |
| `0x46a0530..0x46a08fc` | 972 | 916 | serializer B (972 B), node copy B |
| `0x46a0900..0x46a0b66` | 614 | 542 | serializer A (614 B), node copy B |
| `0x5364340..0x53645a6` | 614 | 554 | serializer A (614 B), node copy A |
| `0x53645b0..0x536497c` | 972 | 928 | serializer B (972 B), node copy A |

## Observations

- Source shape: a derived Serialize on `enum StakingLink { Requested { staking_user: User }, TradingUser { staking_user: User },
  StakingUser { trading_user: User } }`, tag byte at +0, the 20-byte user at +1. Node strings: `Requested`, `TradingUser`,
  `StakingUser`, `staking_user`, `trading_user` (.rodata 0x92486a, 0x924873, 0x92487e, 0x9246d4, 0x9246e0).
- The 614-byte body writes map(1), the variant name, then map or array length 1 depending on the rmp-serde struct-map
  config byte (+0xb), and calls an out-of-line `SerializeStructVariant::serialize_field` (0x526efb0 in copy A, 161 B,
  registered by RE-010-alt-action-serializers). That callee hex-encodes the 20 bytes into a 42-byte `0x...` buffer
  and calls rmp `write_str`: the user serializes like alloy-primitives `Address`.
- Copy A (0x5364340, 0x53645b0) and copy B (0x46a0900, 0x46a0530) are the same compiled bodies with different callee
  addresses (copy B calls rmp `write_map_len` 0x3d4f6d0, `write_array_len` 0x3d50270, `write_str` 0x41c6110 and
  serialize_field 0x4127500). The census checks that each relocation symbol maps to one address per copy.
- Harness: the RE-009 wave-9 harness source with `StakingLink` replacing the `Bytes21` stand-in, user =
  `alloy_primitives::Address` (1.7.3, vendored), serde 1.0.229 and rmp 0.8.14 / rmp-serde 1.3.0 vendored trees (the
  patch table of RE-002-i11389-p18-alloy-hex14), jemalloc via `jem/`, codegen-units 16. `LinkCompany` adds two more
  struct-variant users of `serialize_field::<Address>`; it is a build device, and whether it is needed was not tested.
- `offline.log`: two clean builds give identical bodies; `--survey` shows every target qualified.
- Scratch observation (not committed, no registered number rests on it): with the RE-009 `Bytes20`-style newtype
  (serialize_bytes) as the user instead of `Address`, the 614-byte body came out 624 bytes with `serialize_field` inlined.

## Inferences

- Node 115 serializes the `StakingLink` user with the alloy `Address` serde impl (hex string), so the user type in that
  map serializes as an `Address`, not as raw bytes.

## Unknowns

- Which two rmp-serde configurations serializer A and B are in the node (`to_vec_named` / `to_vec` in this harness,
  modules `m1` / `m2`), and which first-party paths own the two node copies.

## Reproduce

```sh
sh build.sh OUT1; sh build.sh OUT2
python3 -B census.py --generate OUT1/release/deps OUT2/release/deps
python3 -B census.py
python3 tools/run_tests.py --only tests/test_i11389_p18_staking_link_115.py
```

Owner (2026-12-23, abci lead): the four windows are registered under staking, not abci. StakingLink is a staking type
(type-owners.tsv in RE-001-node115-function-owners, basis reviewed) and each body is its derived Serialize, called once from a
generic rmp-serde helper. census.py now writes component staking; see RE-001-node115-function-owners/abci_moves.py (TYPE_BODIES).
