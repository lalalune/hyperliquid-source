# RE-012-i11361-oi-cap-and-auction-replies

- **Issue:** `#11361` (`hl-node` APIs on synchronized state)
- **Target:** Linux x86-64 `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)

Extends the `#115`-grounded refused-writer `/info` dispatch in `src/hl-node` to three additional
`/info` endpoints (`perpsAtOpenInterestCap` on Main DEX, `gossipPriorityAuctionStatus`, and
`aqav2InterestHistory`), bringing remaining ungrounded `/info` routes from 15 down to 12.

## Writer Census & Interpreted #115 Replies

`verify.py` reads the pinned `#115` ELF strictly as data (never executing it) and proves both the
writer census across `.text` and the live x86-64 interpreted replies via `tools/x86_115.py`:

| Endpoint | #115 Store | Sole Writers in #115 | `hl-node` Action Status | Interpreted #115 Reply |
| --- | --- | --- | --- | --- |
| `perpsAtOpenInterestCap` (Main `dex=""`) | Clearinghouse `+0x3d0` (`assets_at_oi_cap: BTreeSet<Perp>`, zeroed in `0x447edf0 @ 0x447f65b`) | `VoteGlobalAction` word 30 (`GlobalVote::l`) in `0x28cd7a0`, `0x538cd30`, `0x5397b50` | Refused (`global_votes.rs` accepts only word 51 `G`) | `200 []` (`0x2eed380 -> 0x2eec960 -> 0x44883f0 -> 0x2ef4640`); positive controls `["BTC"]`, `["BTC","ETH"]` |
| `gossipPriorityAuctionStatus` | Exchange `+0x38e0` (`NoopAux`) / `+0x4450` (`LiveAux`), `Option<GossipPriorityAuction>` | `VoteGlobalAction` in `0x28cd7a0 @ 0x28d1ea8`, `0x538cd30 @ 0x5391424`, `0x5397b50 @ 0x539c244` (all other 14 FDEs read-only) | Refused (`global_votes.rs` accepts only word 51 `G`) | `200 null` (`0x2a57250 -> 0x2f003b0`) |
| `aqav2InterestHistory` | Exchange `+0x398` (AQAv2 token history map, checked after `token < spot_tokens.len` at `0x2a37390`) | `ValidatorL1VoteAction::ModifyAqav2`: `0x4da8390`/`0x4da8e10` <- `0x55c1110`/`0x55c1580` <- `0x50d3f40`/`0x50d3530` <- `0x54cae80`/`0x54ca6b0` (`VoteGlobalAction` `0x538cd30`/`0x5397b50` + helpers `0x54cf1b0`/`0x54cf3c0`) and `0x54cbc70`/`0x54cc2e0` (`ValidatorL1Vote` `0x50a4f80`/`0x50a53b0`) | Refused (`block_actions.rs` refuses `validatorL1Vote` and all non-`G` `VoteGlobalAction` choices) | `200 null` (`0x2efbad0`, matching `RE-012-i11361-interest-reply`) |

Unknown DEX names on `perpsAtOpenInterestCap` remain `500 null` (via `refused_writers::refused`),
and Main `perpsAtOpenInterestCap` with no loaded perp markets stays `500` state-not-loaded
(matching `perpDexLimits`, `perpDexs`, and `perpDexStatus`).

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i11361-oi-cap-and-auction-replies/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_i11361_oi_cap_and_auction_replies_115.py
(cd research/work-items/RE-012-i11361-oi-cap-and-auction-replies && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test oi_cap_and_auction_replies --test wired_info_routes --test refused_writer_replies
```

All progress gates in `research/progress.json` remain unchanged.
