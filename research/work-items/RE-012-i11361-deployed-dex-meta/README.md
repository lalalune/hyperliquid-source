# RE-012 #11361 · meta, margin tables and account replies for created DEXes

- Component ID: info-api / hl-node HTTP server
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (interpreted replies), inference (names)
- Scope included: `/info` requests `meta`, `allPerpMetas`, `marginTable`, `perpDexStatus` and
  `clearinghouseState` with the name of a DEX that a user created.
- Not included: `activeAssetData`; settings of single assets (row +0x3c0) and added margin tables, which are in
  `RE-012-i11361-deployed-dex-settings`; accounts on such a DEX; the division behind `perpDexStatus`.

`verify.py` reads the ELF as data and interprets its functions on synthetic registry rows. `observations.txt`
has the replies and six one-byte controls, `vectors.json` the same replies for the Rust tests.

## Findings

1. `meta` (`0x297b760`) looks the DEX up and projects its row (`0x2f18a60`); `allPerpMetas` (`0x237b7f0`) does
   the same with every row, Main first. An unknown name gives tag 0x156.
2. A new DEX has one custom margin table, number 50, with an empty description and one tier of leverage 50
   (`0x3c41b70`). It is listed also when no asset uses it. Main in the same reply has no `marginTables`
   member when it has no custom table.
3. Each asset has `deployerFeeScale`, `"1.0"` by default. On a Star DEX (word at row +0x408) the default is
   `"5.0"` and `growthMode` is `"enabled"` (`0x449d7f0`).
4. Mode 1 gives `onlyIsolated` and `marginMode` `noCross`, mode 2 `onlyIsolated` and `strictIsolated`. A halted
   asset, by its global ID in the set at +0x4c8, has `isDelisted`. An asset on table 0 has `maxLeverage` 3.
5. `marginTable` (`0x297c430`) answers 0 to 50 and refuses other numbers with tag 0x16a. Table 0 has no tiers.
6. `perpDexStatus` writes the net deposit in USD, `"0.0"` for a DEX without deposits.
7. `clearinghouseState` (`0x297bb50`, `0x2b91f90`) of a user without an account on the DEX is the reply of an
   empty account with the block time. `subAccounts` nests the same reply
   (`RE-012-i11361-sub-accounts`, point 2).

## Implementation

`http_server/deployed_dexs.rs` makes the metadata and tables; `clearinghouse_state::empty_json` the empty
account. The state of a created DEX in `hl-node` has no place for accounts, and no action moves money into one.
Before this change all six requests were refused for a created DEX.

## Reproduce

    python3 -B research/work-items/RE-012-i11361-deployed-dex-meta/verify.py
    cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib deployment_tests::info
    bash research/work-items/RE-012-i11361-deployed-dex-meta/controls.sh

`controls.sh` puts one fault at a time into the Rust source; the tests must fail. `offline.log` is the recorded run.
