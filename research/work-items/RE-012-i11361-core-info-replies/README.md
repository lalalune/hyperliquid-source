# RE-012-i11361-core-info-replies

Target: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope

Grounds the six remaining `/info` routes that `hl-node` already answers without a cited `#115` packet in `RE-012-i11361-request-inventory` — bringing `#115` packet coverage of all answered `/info` routes to **52/52 (100%)**:

1. **`maxMarketOrderNtls`** (`rel[0x64e6d80] = 0x2f16100` -> `0x2ef6820`): constant table `[[25,"30000000.0"],[20,"5000000.0"],[10,"2000000.0"],[1,"500000.0"]]` without an engine lock.
2. **`spotMeta`** (`0x2a49610` -> `0x2667140` -> `0x2ef5c90`): emits `{"universe":[],"tokens":[]}` for both `includeDebugDetails: false` and `includeDebugDetails: true` when no spot tokens are listed.
3. **`spotClearinghouseState`** (`0x2a3af70` -> `0x296a390` -> `0x2efe550`): reads `Exchange + 0x3f0` user balances and emits `{"balances":[]}` when absent.
4. **`delegatorSummary`** (`0x2a5a490` -> `0x2ef4290`): checks `Exchange + 0x80` (`native_token`); when absent (`0`), emits `{"delegated":"0.0","undelegated":"0.0","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}`.
5. **`maxBuilderFee`** (`0x2a43d70` -> `0x2b6e2b0` -> `0x2f00030`): reads `Exchange + 0x13f8`, emitting bare integer `0` when absent (and positive control `12`).
6. **`approvedBuilders`** (`0x2a4e390` -> `0x2ef6f80` -> `0x2eb1d90`): reads `Exchange + 0x1348`, emitting `[]` when absent (and positive control `["0x0a..","0xfe.."]`).

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i11361-core-info-replies/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_i11361_core_info_replies_115.py
(cd research/work-items/RE-012-i11361-core-info-replies && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test core_info_replies
```
