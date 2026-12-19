# RE-008-alt-token-info-decoders: the spot `TokenInfo` MessagePack reader in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Three functions (43,629 bytes) compiled from this source equal #115 at every byte outside their relocated fields
(40,909 of those bytes are raw-equal, see `census.py --verify` in [offline.log](offline.log)). They are new windows.

| Function | Owner | Functions | Bytes each |
|---|---|---|---:|
| `rmp_serde` reader `any_inner` of `TokenInfo` (`__Visitor`) | `assets` | 0x1a83670, 0x3176ce0, 0x4b11390 | 14,543 |

The readers spell the record's own field names (`deploy_gas_wei`, `non_circulating_users`, ...) in their
constants, so `census.py` assigns them to the record's owner. `assets` owns `TokenInfo` on main already: its
`expecting` text (`struct TokenInfo`, 0x292ceb0) and field identifier `visit_str` (0x2867040) are registered there,
and [RE-001-node115-token-info-pretty](../RE-001-node115-token-info-pretty/) attributes the writer to `assets`.

## How the type was recovered (observed in #115)

The harness is the one of [RE-008-alt-user-state-rows](../RE-008-alt-user-state-rows/); only `TokenInfo` in
`harness/l/src/trackers.rs` changes. The old definition (all `Option` fields with `serde(default)`,
`frozen_users: BTreeSet<User>`) built a 14,988-byte reader.

- Map path of 0x1a83670: one call to the `BTreeSet<User>` reader (0x1a391d0, +0xa39) and one `deserialize_option`
  (0x22a6b50, +0xb7b), where the old definition had two `BTreeSet` readers. The init block stores the `None`
  niche of an `Option` field (`mov qword ptr [rsp + 0x3a0], 2`) where the old build stored a default.
- The matched JSON reader of the same record in
  [RE-004-i3908-assets-json-struct-readers-wave2c](../RE-004-i3908-assets-json-struct-readers-wave2c/src/w2c.rs)
  has `frozen_users: Option<BTreeSet<..>>`, no `serde(default)` on `deployer`, `evm_contract`, `full_name`,
  `seeded_usdc`, and `serde(default)` only on `annotation`.

With that definition all three copies are 14,543 bytes and equal outside relocations (offline.log).

## Not registered here

- `TokenInfo::__Visitor::visit_seq` 0x1805380 and 0x2f89c10 (3,317 bytes each) are equal outside relocations
  in the same build (last command in offline.log), but `census.py` gives them no owner: their own constants
  name only the field types (`struct TokenSpec`, `tuple struct Wei`, ...), not `TokenInfo`, and derived
  `visit_seq` methods are not given the `vendored-crates` tag. They stay uncompared until the owner rule covers them.
- The third copy 0x47dc830 is 3,494 bytes in #115 and 3,317 here; the BTreeSet reader it reaches (0x4af3450) is
  2,818 bytes in #115 and 3,109 here. Not solved.

## Rebuild

The final link fails because the `_rjem_*` allocator symbols are not supplied. The compared objects are written
before that step.

```sh
cd research/work-items/RE-008-alt-token-info-decoders/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu
cd ../../../..
python3 research/work-items/RE-008-alt-token-info-decoders/compare.py $OUT/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-token-info-decoders --register
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-token-info-decoders --verify
python3 tools/run_tests.py --only tests/test_alt_state_decoders_115.py
```

New code is MIT.
