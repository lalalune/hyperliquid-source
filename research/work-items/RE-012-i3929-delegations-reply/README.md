# `delegations`, `fileSnapshot` and `webData2` replies of node #115

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The target was not run. `check.py` interprets its instructions on constructed state.

`hl-node` (#11358, #11361) answered these three requests with objects made up for its own
engine. [A change of the same day](../RE-012-i11361-unsupported-info-responses/) made all
three fail with status 500. This packet adds the real reply to `delegations`, and the one
of `fileSnapshot` for clients that are not local.

## Observed in the target

`delegations` runs `0x2a37dc0`. It calls the reader `0x2b7c2b0`, and the reply goes
through `0x2efbf90` to the list writer `0x2eb7600` and the row writer `0x2ed8120`.

| Step | Behaviour | Address |
|---|---|---|
| No native token | an empty list | `0x2b7c2bf` |
| Map of the user | +0x19e8 of the Exchange. The staking state is at +0x18f8 (`0x2a5a5cc`), and `delegatorSummary` sums the same map at +0xf0 of that (`0x3c3b249`) | `0x2b7c384` |
| No entry for the user | an empty list | `0x2b7c405` |
| Order | ascending address of the validator, as stored. `0x4551930` is a binary search | `0x2b7c391` |
| `amount` | wei divided by 10^weiDecimals of the native token, as binary64 | `0x2364948` |
| `lockedUntilTimestamp` | whole milliseconds since 1970, and 0 for earlier times | `0x2364850`, `0x2364bd2` |
| Text | `amount` is a string with one to ten decimals, the time is a number | `0x2ed8195`, `0x2ed81be` |

`vectors.tsv` has seven cases: no native token, no entry, one row, a wrapped ring,
times before 1970, a leap second, and eight rows with 18 decimals. Four one-byte
changes of the target code each change some of the replies.

`fileSnapshot` replies `null` (`0x2efb454`). For a client other than `127.0.0.1` and `::1`
the request arm logs a line, writes nothing and replies the same, as
[found before](../RE-015-node115-info-api-identity-batch-11/).

`webData2` has [13 members that are always written](../RE-011-i3921-info-api-web-data2-wave3-115/).

## In `hl-node`

- `delegations` has the rows above. `tests/info_state.rs` replays `vectors.tsv`
  through HTTP.
- `fileSnapshot` writes no file here. A client that is not local gets `null`. It was status
  403 with a made-up text. A local client still gets status 500.
- `webData2` still gets status 500. The state has no leading vaults, ledger sums or asset
  contexts.
- `spotMeta` had the #115 layout, but a zero identifier for tokens without one, no full
  name, contract or fee share, and the canonical flag only for token 0. None of these was
  read from state. It now gets status 500 if the state has a token, or if debug details are
  requested.
- `InfoApiServer` of `src/info-api` had the same made-up replies to `fileSnapshot`,
  `webData2` and `webData3`, and a `height` in `exchangeStatus`. They are gone.
  `NodeEngine::info_state_snapshot`, which only tests called to feed it, is removed. It had
  raw wei as balances and made-up market names.

## Limits

- The map has a second representation, a B-tree (`0x2b7c2ed`, `0x2b7c3e1`). It leads to the
  same row code, and was read but not interpreted.
- The entry writers of `serde_json`, the allocator, `memcmp` and the growth of the row vector
  are replaced by models, from the
  [behavior packet](../RE-015-node115-info-api-behavior-emulation/) or in `check.py`.
- `hl-node` takes the token named `HYPE` as the native token, as it does for
  `delegatorSummary`.
- The other replies of `InfoApiServer` were not reviewed here.

## Checks

```
python3 -B research/work-items/RE-012-i3929-delegations-reply/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
```

`offline.log` has the output, and seven deliberate faults in the source that each
fail a test. The tests ran on macOS, where `tests/loopback_processes.rs` is left out.
