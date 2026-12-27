# RE-012 #11361 · Synchronized Main entry of `allPerpMetas`

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0182ec51d2a92c9f8bb1d3b2d205b1f4d843f4a7`. Static ELF analysis and
loopback requests to the independently built server with synthetic state. The
captured node was read only, never executed or emulated.

## Bounded result

The reconstructed server answers request arm 36, `allPerpMetas`, for its one
configured Main DEX when the perpetual market list is nonempty, the custom
margin-table map is empty, and every market has a nonzero built-in margin-table
ID below 50. The response is an array containing one metadata object. This is a
separate request from Main `meta`; that existing arm's behavior is unchanged.

Market order is preserved. Each universe row emits `szDecimals`, `name`,
`maxLeverage`, and `marginTableId`; false `onlyIsolated` and `isDelisted` fields
are omitted. The object ends with `collateralToken: 0`, the local Main/USDC
invariant. The narrowed empty custom-map case has no `marginTables` field.

States outside this guard retain the existing HTTP 500 unsupported response.
Additional DEXs, custom table descriptions, and isolation state
have no faithful public synchronized input here. A market that validators
halted has had `isDelisted` since
[the packet about live votes and halts](../RE-012-i11361-live-vote-and-halt-replies/README.md). Non-built-in IDs fail the
explicit boundary guard. Even an unused nonempty custom map is rejected rather
than silently dropping the native `marginTables` member. Existing data-error
HTTP 422 and JSON-syntax HTTP 400 behavior is unchanged.

## Static observations

The [trace](observations.txt) authenticates the complete target, derives bounds
from `.eh_frame`, fully decodes 13 selected FDEs, and checks linked virtual
addresses. In-memory corruption controls reject altered request/response table
entries, literals, offsets, strides, branches, delimiters, and leverage paths.
No artifact bytes are changed.

* The `allPerpMetas` label at `0x5f6361` is referenced by relocation
  `0x643ac20`. Request dispatch `0x600060[36]` selects `0x29759f9`; the ready
  vector receives response tag 6 at `0x2974db1`. The outer poll at `0x2982340`
  installs vtable `0x6442800`, whose poll relocation is `0x297a980`.
* Wrapper `0x29b90c0` calls closure `0x2a36bc0` at `0x29b9139` and `0x29b9942`.
  The closure reads the synchronized row begin/count at native `+0x1338` and
  `+0x1340`, with stride `0x510`, then calls reader `0x237b7f0`.
* The reader passes native context `+0x90` through GOT relocation
  `0x64e5090 -> 0x2f18a60`. It preserves input order, advances input rows by
  `0x510`, and produces response rows with stride `0x40`. The zero-row branch
  returns an empty vector; this does not establish that the reconstruction has
  a loaded Main ledger, so its empty state remains unsupported.
* Response dispatch `0x642598[4]` selects `0x2f00f46`, which calls wrapper
  `0x2efa8e0`. Its writer `0x2eb99a0` emits `[`, calls object writer
  `0x2f18910` for each `0x40`-byte row in order, separates rows with commas,
  and emits `]`. Empty vectors therefore serialize as `[]` when the target has
  such a result.
* Conversion `0x2f18a60` maps the universe and carries native collateral at
  `+0x58` to response `+0x38`. Object writer `0x2f18910` emits `universe` first,
  tests the custom-table count at `+0x30`, skips `marginTables` when zero, and
  emits `collateralToken` last.
* The shared row builder at `0x2f18430` resolves tables through
  `0x64e6dc0 -> 0x3c43150`. The unsigned built-in boundary compares against 50.
  It reads the zero-bound tier's leverage byte directly and does not call the
  separate default-leverage clamp `0x420adb0`. The initializer at `0x38dfb50`
  starts at ID 1, writes the ID as the leverage byte, and increments it. Thus
  the supported public boundaries are IDs 1 and 49 with leverages 1 and 49.

## Replay and offline checks

Run from the repository root with Python 3, Capstone 5.0.7, and Rust 1.97.1:

```sh
p=research/work-items/RE-012-i11361-all-perp-metas
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
cargo +stable test --locked --offline --manifest-path src/info-api/Cargo.toml --no-fail-fast
cargo +stable test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --test meta --test info_state --test info_request --test margin_table --no-fail-fast
make verify
git diff --check
```

The exact replay diff passed. The Info API run passed 96 tests. The focused
node run passed 11 tests: 2 metadata integration tests, 4 `info_state`, 4
`info_request`, and 1 `margin_table`. New controls cover exact ordered JSON and
escaping, IDs 1 and 49, repeated reads with unchanged state roots, absent
markets, IDs 0, 50 and `u32::MAX`, a nonempty custom map, HTTP 422 data errors,
HTTP 400 JSON syntax errors, and the unchanged Main `meta` response.

`make verify` passed, including artifact signatures and evidence manifests.
`make catalogue-check` failed with `Stale catalogue:
docs/assets/research-progress.svg; run make catalogue`. The same check at the
same base with only this new evidence packet temporarily removed reproduced the
failure, so it is not caused by this change. No catalogue or generated progress
file was edited. The broad `make test` suite was not run and no broad-suite pass
is claimed.

Current-main dependency resolution worked unchanged with `--locked --offline`.
No temporary `bytes` alignment or other dependency workaround was needed.

## Remaining gaps

This is a bounded live-state projection, not a synchronized Main state import
or whole-node equivalence claim. Additional DEXs, custom table descriptions,
nonempty `marginTables`, isolation state, native error-body
equivalence, and empty-ledger availability remain open. The captured node was
never executed; there was no public networking or signing. No gate or
byte-coverage credit is claimed.
