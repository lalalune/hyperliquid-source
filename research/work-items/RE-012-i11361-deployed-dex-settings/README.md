# RE-012 #11361 · fee settings and added margin tables in `meta` of created DEXes

- Component ID: info-api / hl-node HTTP server
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (interpreted replies), inference (names)
- Scope included: `/info` requests `meta`, `allPerpMetas` (the same projection of each row) and `marginTable` for
  a created DEX whose deployer has set fees of single assets (row +0x3c0) or added margin tables.
- Not included: the admission of the two actions; `activeAssetData` of an asset on an added table, which uses the
  same table lookup in `hl-node` but has no interpreted reply; a Star DEX with such settings, for which only the
  branch at `0x449d820` was read: it returns the fixed settings before the lookup.

`verify.py` reads the ELF as data. The target's own writers change a synthetic registry row, then its readers and
reply writers are interpreted as in `RE-012-i11361-deployed-dex-meta`. `observations.txt` has the replies and four
one-byte controls, `vectors.json` the same replies for the Rust test.

## Findings

1. An asset with settings shows its scale in `deployerFeeScale`, also when it equals the default (`0x449d7f0`
   finds the 48-byte entry of the asset; without one the scale is `1.0` and the mode disabled).
2. `growthMode` is `enabled` or `blocked`, and absent when disabled.
3. `lastFeeScaleChangeTime` is the time that `0x448c930` stores, with 0, 3, 6 or 9 digits of the second. An asset
   without a time does not have the member. `0x448d090` sets the mode alone: an entry that it writes keeps the
   scale but has no time.
4. `marginTables` has every table of the DEX from number 50, used or not. `lowerBound` is in USD, the stored bound
   divided by 10^6. `maxLeverage` of an asset is that of the first tier of its table.
5. `marginTable` answers these numbers too and refuses the next free one with tag 0x16a.

## Implementation

`http_server/deployed_dexs.rs` reads the tables and fee settings that the deployer's actions and the vote on the
growth mode store. Before, `meta` and `allPerpMetas` had no reply (an error of this engine, not one of #115) for a DEX
with such settings, and `marginTable` refused every added table. A second test sends signed `setDeployerFees`,
`insertMarginTable` and `setMarginTableIds` blocks and reads the replies, also after a restart; its expected texts
follow the format above and are not interpreted replies.

## Reproduce

    python3 -B research/work-items/RE-012-i11361-deployed-dex-settings/verify.py
    cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib deployment_tests::info
    bash research/work-items/RE-012-i11361-deployed-dex-settings/controls.sh

`controls.sh` puts one fault at a time into the Rust source; the test must fail. `offline.log` is the recorded run.
