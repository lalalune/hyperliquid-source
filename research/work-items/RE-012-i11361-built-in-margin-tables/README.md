# RE-012 #11361 · Built-in marginTable replies on the main DEX

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d3234f7d7819d7d40036faeca0779479bb05edbd`. Static ELF analysis and
loopback requests to the independently built server with synthetic state.

## What the handler can answer

The existing HTTP route returned 500 for every `marginTable` request.
With a configured main DEX, built-in IDs 0 through 49 have a complete
response even when no market uses that particular table. The description
is empty. Zero has no tiers. Each positive built-in has one tier with a
quoted lower bound of `"0.0"` and integer maximum leverage equal to the ID.

The implementation reuses the clearinghouse's built-in ID limit, the
decimal writer and the Info API table serializer. It uses a nonempty main
market list as conservative local evidence of a configured DEX. The
`PerpLedger` stores only main-DEX markets and registers them at index 0
when constructing an exchange. Without markets, for a named DEX, or for
IDs at least 50, the local unsupported path stays at 500. The stored custom
tiers lack descriptions. These limitations do not establish the native
error response or imply a native market-count test.

## Static observations

The [trace](observations.txt) records selected instructions, all 25 full FDE
hashes, jump tables, relocated targets, literals and four threshold controls.
All addresses are linked virtual addresses.

* [Request 34](../RE-001-node115-integration-20261217/info-query-links/routes.tsv)
  selects `0x2975a73`. The poll chain reaches `0x29b4ca0`, then `0x2a51d10`.
  Both read branches call `0x297c430`. It passes the registry at +0x1330 to
  `0x446af70`. An empty DEX string goes to `0x446afee`, which checks for
  a nonempty registry and uses the first slot.
* The [query](../RE-007-node115-margin-search-users/) branches at `0x297c476`.
  Below 50 it skips custom lookup and calls the
  [resolver](../RE-007-node115-margin-resolver/) at `0x3c43150`. This returns
  a description with length zero and a pointer to `0x64fb8f0 + 32 * id`.
  The lazy initializer `0x38dfb50` starts with 256 empty deques and inserts a
  zero key and a leverage byte equal to the index for indices 1 through 255.
  Slot zero remains empty. The HTTP path has no first-tier requirement.
* The conversion at `0x2f138f0` copies the description and passes a tier
  iterator to `0x2ee67a0`. Exhaustion returns a zero-length vector.
  At `0x2ee68ac` and `0x2ee68af` the first key and value byte +24 feed a
  binary64 division by 1,000,000 and a byte copy, respectively.
* The successful `0x1a2` path emits tag 36 at `0x29747d2`. Its response
  enters `0x2efb720`, calls `0x2f13b90` and publishes 200. This writes
  `description` then `marginTiers`. The array writer handles zero length
  without calling the row writer. `0x2f13a70` writes `lowerBound` through
  the [quoted decimal writer](../RE-015-node115-delegator-summary-json/)
  and `maxLeverage` through the unsigned byte path at `0x2ec0710`.

## Replay

Run from the repository root with Python 3.12, Capstone 5.0.7 and rustc
1.95.0. See [selected output](offline.log) for the before and after results.
Apply the new Rust test alone to the base to reproduce the failing status.

```sh
p=research/work-items/RE-012-i11361-built-in-margin-tables
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
CARGO_BUILD_JOBS=3 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --test margin_table --test info_state \
  --test info_request --test leverage --test offline_server_and_state_api --no-fail-fast
```

The test checks all 50 responses, omitted and explicit empty DEX names,
a stored custom ID, missing IDs, malformed bodies and unchanged engine
state root. No captured program ran. Full Info API acceptance remains open.
