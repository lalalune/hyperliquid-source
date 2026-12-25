# RE-012 #11361: `perpsAtOpenInterestCap` for Main and for created DEXes

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: which coins does #115 list for a given registry row?
- Claim status: observation for `vectors.json` and `observations.txt`, within the limits below.
- Builds on [the replies about Main](../RE-012-i11361-oi-cap-and-auction-replies/README.md), on
  [the test of one asset](../RE-006-oi-cap-at-cap-test-115/README.md) and on
  [the rows of created DEXes](../RE-012-i11361-deployed-dex-replies/README.md).
- Scope excluded: the writers of the open interest, WebSocket, progress gates. No byte window is registered.

## Method

`verify.py` lays out registry rows (0x510 bytes) and interprets what the reader does at `0x2a4eb83`:

| Address | What |
|---|---|
| `0x446af70` | the lookup of the DEX by name |
| `0x2eed380` | the set of the names, sorted, each once |
| `0x2eec960` | the walk over the universe of the DEX |
| `0x44883f0` | the test of one asset, with the sum `0x37c1480` over the DEX |
| `0x2ef4640` | the writer |

`vectors.json` has 101 cases: 21 written ones and 80 drawn by a fixed seed around the two caps.

## Observations

1. Main (sentinel at row +0x378) lists the stored set at +0x3d0. An asset outside the universe is passed over.
2. **A created DEX has no stored set. Every asset is tested when the request comes in.** An asset is listed if its price
   times its open interest is above nine tenths of its cap, or if the sum over the DEX is above nine tenths of
   the total cap. In the second case all assets are listed.
3. Exactly nine tenths is not above. The part is taken in binary64 and cut to an integer: of 11 it is 9.
4. The price is the word at +0x20 of the 0x60-byte price row, the open interest the map at row +0xf0, the caps the
   map at +0x30 of the schema box, the total the word at +0x478.
5. A price of 2^63 or more lists an asset that has a cap, also without open interest. A product or a sum above
   2^63 - 1 counts as above the cap.
6. The coins have the order of their names. An unknown name is an error (`0x156`), and so is `ALL_DEXS`.

## Result for `hl-node`

`OpenInterest::at_cap` in `src/exchange/src/perp_caps.rs` is the rule for both kinds of DEX. The check of an order
uses the same code. `deployed_dexs::at_open_interest_cap` gives the names. `hl-node` refused the request for a
created DEX with a local error before; it answers it now. It has no trades there, so the open interest is empty and
the reply to a node without them is `[]`, as in the case `a new DEX without trades`.

The web data has the same set. `0x2eed380` has three direct callers: two in the reader above, and `0x2b81488` in
`0x2b80e80`, which makes the state of one DEX. Its callers are `0x2b7d568` in the reader of `webData2` and `0x2381003`
in the row collector `0x2380f50` of `webData3`. So `at_open_interest_cap` can serve them too; it does not yet.

## Limits

- For Main `hl-node` still gives the empty set. Only a `VoteGlobalAction` that it refuses writes it.
- #115 panics if an asset has no price or a cap is 2^63 or more. `hl-node` gives a local error then.
- Served in the interpreter: allocator, `memcpy`, `memset`, `memcmp`, `bcmp`.
- The prices of `hl-node` are those of the registration and of `setOracle` (RE-007-i3920-set-oracle). There are no trades.

## Checks

```sh
p=research/work-items/RE-012-i11361-capped-perps
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib deployment_tests::info
bash $p/controls.sh
```

`verify.py` changes one byte of the target in four places and sees other replies each time. `controls.sh` makes six
faults in the Rust code; the tests reject each ([offline.log](offline.log)).
