# RE-011-i3921-info-api-web-data2-wave3-115

Clean-room `#![forbid(unsafe_code)]` Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) reconstruction of the uncovered first-party `info-api` (`#3921`) `<WebData2 as serde::Serialize>::serialize` FDE (`0x2f13180`, **`809 B`**, `0` non-reloc diffs, **`29 / 30`** zero-peeking relocations placed -> **`805 / 809 B = 99.51%`** raw-equal).

## Key Findings Grounded in Node `#115`

- `WebData2` serializes 13 mandatory camelCase fields (`clearinghouseState`, `leadingVaults`, `totalVaultEquity`, `openOrders`, `agentAddress`, `agentValidUntil`, `cumLedger`, `meta`, `assetCtxs`, `serverTime`, `isVault`, `user`, `twapStates`) followed by 4 conditionally emitted fields:
  - `spotState` iff `!spot_state.balances.is_empty() || !spot_state.evm_escrows.is_empty()`
  - `spotAssetCtxs` iff `!spot_asset_ctxs.is_empty()`
  - `optOutOfSpotDusting` iff `opt_out_of_spot_dusting`
  - `perpsAtOpenInterestCap` iff `!perps_at_open_interest_cap.is_empty()` (a `BTreeSet` whose 24-byte layout places `len` at `+0x210` in `WebData2`).
- `29 / 30` relocations resolve strictly zero-peeking (`19` disjoint non-`info-api` registered windows, `1` unique `.rela.dyn` GOT entry to `foundation` `node115-thinlto-5c54800`, `9` unique printable-ASCII `.rodata` anchors starting with the serialized key). Only `1` relocation (`+0xee`: unregistered `openOrders` `Vec::serialize` callee) remains honestly masked.

## Verification

- `cargo +1.95.0 test --offline --locked` (`5/5` Rust unit tests)
- `python3 -B -O verify.py --build --double-build --verify`
- `python3 -B -O -m unittest tests/test_info_api_i3921_web_data2_wave3_115.py`
