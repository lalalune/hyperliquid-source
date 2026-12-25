# RE-012-i11361-votes-auctions-and-outcome-meta

Target: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope

Grounds and wires five `/info` endpoints against `#115` ELF writer censuses and live `tools/x86_115.py` interpretation:

1. **`votes`** (`0x2a3b6a0` -> `0x235ed60` -> `0x2efcaa0`): reads `Exchange + 0x1a28` (`c_staking.governance.proposals`). Both empty Ring (`0`) and empty BTreeMap (`I64_MIN`) representations interpret to `200 []`. All governance/validator vote actions (`CValidatorAction`, `VoteGlobalAction`) are refused by `hl-node`.
2. **`outcomeMeta`** (`0x2a389f0` -> `0x2b91db0` -> `0x2efecb0` -> `0x2f16a00`): reads `OutcomeTracker` (`ots`, `qts`, `dts`, and `fs` at `Exchange + 0x248`). Exhaustive `.text` `movsd` census confirms `Exchange + 0x248` is written only by the three `VoteGlobalAction` handlers (`0x28cd7a0 @ 0x28cebc0`, `0x538cd30 @ 0x538e164`, `0x5397b50 @ 0x5398f84`), while `OutcomeTracker + 0x170` is written only by the three deserializers (`0x1866630`, `0x2fedf20`, `0x483ae60`), defaulting absent `fs` to `+0.0` (`0x18667b4: xorpd xmm0, xmm0`). Writer `0x2f16a00` omits `feeScale` on `+0.0`, producing `200 {"outcomes":[],"questions":[],"deployers":[]}` (with positive control `fs=0.5` emitting `"feeScale":"0.5"`).
3. **`perpDeployAuctionStatus`** (`0x2976004` -> `0x29691a0` -> `0x2a56b40` `ecx=0` -> `0x2effc50`) and **`spotPairDeployAuctionStatus`** (`0x29767cd` -> `0x29691a0` -> `0x2a56b40` `ecx=2` -> `0x2effc50`): read `Exchange + 0x45b0` and `Exchange + 0x45f0`, emitting `200 null` on `Option::None` tag `2`. The sole gas-auction constructor `rel[0x64e6b68] = 0x3be5a00` is called exclusively by the three `VoteGlobalAction` handlers (`0x28d31c8`, `0x5392296`, `0x539d0b6`). In `hl-node`, both fail closed with 500 if `eng.deployment()` carries an active auction.
4. **`spotDeployState`** (`0x2a5b8c0` -> `0x2379dc0` -> `0x2ef89b0`): iterates `Exchange.spot_tokens` (`+0xb0`/`+0xb8`, stride `0x158`), skipping native tokens without a deployer (`+0x142 == 0`) and tokens deployed by other addresses, and checks `Exchange + 0x4570` (`register_token_gas_auction`, tag `2` = `None`), emitting `200 {"states":[],"gasAuction":null}`. In `hl-node`, `spotDeployState` fails closed with 500 when `eng.deployment()` carries `spot_tokens`.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i11361-votes-auctions-and-outcome-meta/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_i11361_votes_auctions_and_outcome_meta_115.py
(cd research/work-items/RE-012-i11361-votes-auctions-and-outcome-meta && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test votes_auctions_and_outcome_meta
```
