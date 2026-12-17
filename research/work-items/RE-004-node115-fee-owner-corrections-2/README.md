# RE-004 node 115 fee owner corrections, wave 2 (issue 3913)

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.

Question: which component owns four registered windows that the fees owner
inventory (`RE-004-node115-fees-owner-inventory`) found under other components?

## Observations (re-derived by `check.py`)

| Window | Bytes | Was | Evidence |
| --- | ---: | --- | --- |
| `0x2766800` | 150 | exchange | loads `expecting tuple struct FeeRateMapSerde`; callers decode `VipFees`, `FeeSchedule`, `FeeTrial` and one serde value helper |
| `0x36a54a0` | 150 | exchange | same, second copy |
| `0x54979e0` | 150 | exchange | same, third copy |
| `0x2830170` | 280 | abci | loads key `extra_destination_fractions`; only caller is `FeeSchedule::serialize` `0x2765730`, which loads the same key |

The RE-008 plan for the alternate decoders already lists `FeeRateMapSerde` under
fees. It lists the outer `FeeRateMap` type under exchange, but every decoder
that reaches it is a fees struct.

## Registry change

Component change only, plus a FeeSchedule label for `0x2830170`. Ids, bytes, sources
and relocations do not change. fees gains 730 bytes. Nothing is newly matched and
no gate changes. `RE-009-i3923-abci-relocations-wave2-115/rebuild.py` lists
`0x2830170` in `REATTRIBUTED_TO_FEES` so its replay still finds the window.

## Not changed

- `0x54c6a10` and `0x54c6c90` (fees, labelled `daily_fee_sweep`): no fees string or
  path is loaded; the callees take the `hyperliquidity_ensure_orders` bucket guard
  and read `books.rs` and `spot_meta.rs`; one caller is the spot-deploy action path.
  The body moves dex balances of the `0xfe..fe` address. The owner is unclear and
  "daily" is not shown; left for review.
- `0x2d55e70`, `0x2d56750` (abci) and `0x4da9070` (foundation): their only callers
  are FeeTracker writers at the `referrer_states` and `code_to_referrer` keys, but the
  bodies are the generic base `L1Map<K, V>` serializer. Commit 3d69bbf175 put such
  bodies under foundation, so they are not fees. `0x2d55e70` and `0x2d56750` still
  say abci; that is for the foundation and abci leads.
- `0x1c29280`, `0x33c52f0`, `0x4ab6930` (assets, UserTokenState decoders): only fees
  code reaches them, but the type is assets. Left as assets.

## Limits

Callers come from a scan of every rel32 call, jump, GOT call and RIP-relative load
in `.text`; it can only overcount. Owner here means the struct whose field is
written or read. It does not prove which crate instantiated generic code.

## Replay

```sh
python3 -B research/work-items/RE-004-node115-fee-owner-corrections-2/check.py
python3 tools/run_tests.py --only test_fee_owner_corrections_2_115.py
```
