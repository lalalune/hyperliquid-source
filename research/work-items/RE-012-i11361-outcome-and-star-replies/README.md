# RE-012-i11361-outcome-and-star-replies

Target: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope

Grounds and wires five `/info` endpoints whose underlying `#115` stores can only be populated by actions that `hl-node` currently refuses:

1. **`outcomeTemplates`** (`0x2a588d0` -> `0x2ef49f0`): reads `Exchange + 0x1f8` (`OutcomeTracker + 0x120`, `tem.ntt: L1Map`). Both empty Ring (`0`) and empty BTreeMap (`I64_MIN`) representations interpret to `200 []`. This one is no longer limited to refused actions: blocks run `validatorL1Vote::O` when the ledger has a vote tracker and outcome markets, and the reply lists the templates that such votes register ([live votes and halts](../RE-012-i11361-live-vote-and-halt-replies/README.md)).
2. **`outcomeDeployerLimits`** (`0x2a3f6f0` -> `0x420db30`): reads `OutcomeTracker` at `Exchange + 0xd8`, bounds-checks `venue.len <= 0x64` (`Err 0x158` when >100 bytes), and looks up `venue` in `OutcomeTracker + 0x140` (`dts`, `Err 0x191 "invalid venue"` @ `0x7c8acc` when absent). Both error paths reach the `#115` error join (`0x29754f8` -> `0x2e4a270`) and reply `500 null`. Deployer registration (`0x55da6f0`/`0x55daa20` <- `0x59f7180`/`0x59f6fa0` <- `0x551a070`/`0x54f67f0` & `0x55faa80`/`0x55f99b0`) is reachable only from `OutcomeOperation` actions (`outcomeDeploy`, `validatorL1Vote::O`, `VoteGlobalAction::LL`), all of which `hl-node` refuses.
3. **`settledOutcome`** (`0x2a52620` -> `0x297bcb0` -> `0x2ef4da0`): `0x297bcb0` checks `outcome < Exchange + 0x238` (`nou`) **before** inspecting `only_use_db`, writing `Option::None` tag `3` at `[out + 0xc0]`. Writer `0x2ef4da0` checks `[r15] == 3` and replies `200 null` for both `onlyUseDb: false` and `onlyUseDb: true`.
4. **`settledQuestion`** (`0x2a3a2c0` -> caller `0x29738e0 @ 0x29750cf` -> `0x2ef7df0`): `0x2a3a2c0` checks `question < Exchange + 0x240` (`nqu`) **before** inspecting `only_use_db`, returning `Poll::Ready(None)` (`I64_MIN + 1`), which caller `0x29738e0` maps to `Option::None` (`I64_MIN`) for writer `0x2ef7df0` -> `200 null` for both `onlyUseDb: false` and `onlyUseDb: true`.
5. **`userStarState`** (`0x2a53be0` -> `0x2eed750` -> `0x2eed140` -> `0x2f19330` -> `0x2f00880`): iterates `Exchange.perp_dexs` (`+0x1338`/`+0x1340`, stride `0x510`). Helper `0x2f19330` skips Main (`+0x378 == I64_MIN`), skips non-Star HIP-3 DEXs (`+0x408 == I64_MIN + 1`), and skips Star HIP-3 DEXs whose `Hip3StarState` user map root (`+0x410`) is null (`0`). Because `hl-node` initializes deployed Star DEXs with `Hip3StarState::default()` and refuses `PerpDeploy::Star` (even when deployment is enabled) and `hip3LiquidatorTransfer`, every reachable state interprets to `200 {"dexToState":[]}`.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i11361-outcome-and-star-replies/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_i11361_outcome_and_star_replies_115.py
(cd research/work-items/RE-012-i11361-outcome-and-star-replies && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test outcome_and_star_replies
```
