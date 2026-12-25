# RE-012 #11361 · activeAssetData, from the stored state to the reply

- Component ID: info-api / hl-node HTTP server
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (interpreted replies), inference (names)
- Scope included: `/info` `activeAssetData`: the query `0x2b7ca30`, the builder `0x2ed5b30` with its callees, and
  the reply writer. Main with one account; created DEXes for users without an account there.
- Not included: accounts on a created DEX, which `hl-node` has no place for; several accounts or more than two
  assets; users of account class 2 and more (byte +0x3c of the user row), for whom `0x2c65980` may count another
  balance. No action of `hl-node` sets a class.
  The writer alone was compared by
  [RE-015-i3921-active-asset-data-115](../RE-015-i3921-active-asset-data-115/README.md).

`verify.py` reads the ELF as data and interprets its functions on synthetic states. `observations.txt` has the
replies about created DEXes and the one-byte controls; `vectors.json` all 322 replies for the Rust tests.
A separate scan inverted each of the 43 conditional branches of the builder, of `0x2c65980..0x2c65c60` and of the
query. 25 change a reply. 14 of the others are in `0x2c65980`, which returns early for classes 0 and 1. The
other four are the first use of two statics, the unwinding, and `0x2ed607a`, which these states do not reach.

One piece, `0x2f0196f..0x2f019be`, is computed in Python: two subtractions and two divisions by 10^6.

## Findings

1. A user without an account on a created DEX gets the leverage of the asset, no sizes, nothing available, and
   the mark price. The leverage is that of the first tier of its margin table, but at most 20 (`0x42051d0`,
   `0x420adb0`). It is `isolated` with `rawUsd` `"0.0"` unless the margin mode is the normal one.
2. `markPx` is the first price of the second lane of the asset's prices, divided by 10^(6 - szDecimals).
3. The zero address and `0x4faec93ff98ab58bacb93dda550bcb8294e590ee` are looked up as another address, which the
   process draws at random at first use (`0x64fda20`). So they have no account, also if the state has one.
4. An unknown coin of a known DEX gives tag 0x68, an unknown DEX 0x156.
5. A price of 0, and an asset on table 0, which has no tiers, make #115 panic in this query: a division by zero
   and an `unwrap` (`0x5c9f150`).
6. For Main the existing Rust code gave each of the 287 replies: 271 are different, over balances, cross and
   isolated positions of both sides, margin of resting orders, and tables with two tiers.

## Implementation

`active_asset_data::created_json` answers for a created DEX. Before, `hl-node` refused these requests. In the two
cases where #115 panics it still answers 500. The code for Main is unchanged and now has all replies as a test.

## Reproduce

    python3 -B research/work-items/RE-012-i11361-active-asset-data/verify.py
    cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- active_asset deployment_tests::info
    bash research/work-items/RE-012-i11361-active-asset-data/controls.sh

`controls.sh` puts one fault at a time into the Rust source; the tests must fail. `offline.log` is the recorded run.
