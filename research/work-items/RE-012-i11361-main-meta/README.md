# RE-012 #11361 · Built-in Main `meta`

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3fa6a135961fe836884a22a9c5c963e15c03d50f`. Static ELF analysis and
loopback requests to the independently built server with synthetic state.
The captured node was read only, never executed or emulated.

## Bounded result

The reconstructed server now answers `meta` only for its configured Main DEX,
with a nonempty market list, no custom margin-table map, and every market on a
nonzero built-in margin table ID below 50. An omitted or empty `dex` selects
Main. Other states retain the existing HTTP 500 unsupported response; malformed
`dex` values retain HTTP 422. `allPerpMetas` and `perpDexStatus` are not part of
this item.

Each row preserves ledger order and emits `szDecimals`, `name`, `maxLeverage`,
and `marginTableId`. False `onlyIsolated` and `isDelisted` fields are omitted.
The reply then emits `collateralToken: 0`, the local Main/USDC invariant. There
is no `marginTables` field in this narrowed empty-map case. Custom table
descriptions are unavailable, so even an unused nonempty custom map remains
unsupported rather than being silently dropped.

## Static observations

The [trace](observations.txt) authenticates the complete target, derives bounds
from `.eh_frame`, fully decodes 17 selected FDEs, and checks the following linked
virtual addresses. It also rejects altered in-memory encodings of the critical
branches, offsets, and leverage byte path.

* The `meta` label at `0x459ef4` is referenced by relocation `0x643aa10`.
  Request dispatch `0x600060[3]` selects `0x297611a`; success stores tag 5 at
  `0x2974c26`. The poll chain reaches reader `0x297b760` through two call sites
  in `0x2a54310`. Response dispatch `0x642598[3]` reaches `0x2f01075`, wrapper
  `0x2efda40`, and writer `0x2f18910`.
* Reader `0x297b760` resolves the DEX through state `+0x1330` and GOT entry
  `0x64e6a68 -> 0x446af70`, then calls `0x64e5090 -> 0x2f18a60` with state
  `+0x90`. An empty name takes the registry's first-slot path at `0x446afee`.
* Projection `0x2f18a60` converts universe rows with stride `0x20`. It loads
  native collateral at `+0x58` and stores response collateral at `+0x38`.
  Writer `0x2f18910` emits `universe` first and `collateralToken` last.
* The writer reads the custom-table count at response `+0x30`. Instructions
  `0x2f18974..0x2f18977` jump over `marginTables` when that count is zero.
  This is why the implementation must reject every nonempty custom map.
* Conversion `0x2ee5820 -> 0x2eddfa0 -> 0x2f18430` carries market fields to
  the public row. At `0x2f1847b`, the row builder calls GOT `0x64e6dc0`, the
  same `0x3c43150` resolver used by `marginTable`. The built-in branch compares
  the unsigned ID with 50 and uses base `0x64fb8f0`, stride `0x20`.
* The row builder selects the tier at lower bound zero, reads its leverage byte
  at `0x2f18555`, and stores it directly at public row `+0x3c` at `0x2f18636`.
  It does not call the separate clamped default-leverage helper `0x420adb0`.
  The initializer at `0x38dfb50` starts at one, writes the index as the leverage
  byte at `0x38dfc66`, and increments it at `0x38dfcaf`. Thus IDs 1 and 49 have
  public maximum leverages 1 and 49, not a 20-clamp. The independent
  [built-in table packet](../RE-012-i11361-built-in-margin-tables/) establishes
  the initializer's complete tier layout.
* Row writer `0x2f186b0` establishes field order and independently skips the
  two false flags at `0x2f187bb` and `0x2f187ee`.

## Replay and tests

Run from the repository root with Python 3.12, Capstone 5.0.7, and Rust 1.95.0:

```sh
p=research/work-items/RE-012-i11361-main-meta
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
CARGO_BUILD_JOBS=3 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test   --offline --locked --manifest-path src/info-api/Cargo.toml --no-fail-fast
CARGO_BUILD_JOBS=3 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test   --offline --locked --manifest-path src/hl-node/Cargo.toml   --test meta --test info_state --test margin_table --test info_request --no-fail-fast
```

The Info API run passed 96 tests. The focused node run passed 10 tests: exact
JSON and escaping, omitted/empty Main DEX, IDs 1 and 49, absent optional fields,
unknown DEXs, malformed values, empty markets, IDs 0 and 50, an unrelated custom
map, unchanged roots across queries, and continued `allPerpMetas` rejection.

`make verify catalogue-check` and `make reproduce` passed. The full sequential
`make test` was stopped during script 102/3314 after 101 scripts completed. It
also exposed an unrelated `test_abci_closure_115.py` failure: the generated
`work/index/node-115-fde.tsv` path was absent, including after `make index` and
a direct rerun. A separate unmodified `make test` reproduced that failure before
timing out during script 27. No full-suite pass is claimed.

At the recorded base, unmodified `hl-node` dependency resolution fails before
compilation: `node115-alt-trading-action-deserialize` pins `bytes =1.11.1`,
while the root patch and `net-utils` use 1.12.2. For the focused run only, that
one requirement was temporarily aligned to 1.12.2 and the lock refreshed
offline; all three affected manifest/lock files were restored before any
commit. No dependency change is part of this item.

## Remaining gaps

This is not a synchronized Main state import or whole-node equivalence claim.
Named DEXs, custom table descriptions and `marginTables`, isolation state,
`allPerpMetas`, `perpDexStatus`, and native error-body equivalence remain
open. A market that validators halted has had `isDelisted` since
[the packet about live votes and halts](../RE-012-i11361-live-vote-and-halt-replies/README.md). Full-scope acceptance gates remain unchanged.
