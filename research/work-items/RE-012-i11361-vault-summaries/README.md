# RE-012-i11361-vault-summaries: hl-node vaultSummaries follows the #115 cache rules

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `dcd82736c7`. No reference source for
  the node.
- Claim status: observation for the anchors that `verify.py` re-derives. The cache, filter,
  builder and writer semantics are those of the merged info-api packets cited below; this packet
  re-checks the instructions hl-node depends on and does not repeat their emulation. Inference and
  unresolved items are labelled.
- Scope included: request 14 (`vaultSummaries`) in `hl-node`: the startup build, the
  count-only refresh and the wall-clock creation window, on top of the record builder, filter and
  writer that main already wires.
- Scope excluded: parent and child vaults, vaults with positions or lending, the HTTP shape of a
  #115 panic, concurrency, byte identity and every progress gate. No byte window is registered.

## Why

PR #13997 (`fdf60151e4`, merged) wired `vaultSummaries` in `hl-node`. It computes fresh records
on every request and refuses when one cannot be priced, "rather than using a stale cache". #115
does use a cache. The node builds it at startup and rebuilds it only when the vault count differs
from the cached record count. Between such changes, #115 replies with the records of the last
build, even after deposits, withdrawals, closes or new positions. This packet corrects `hl-node`
to follow that rule. It keeps main's record builder (`Vaults::summaries`), the info-api filter
and the writer.

## Evidence

All addresses are static ELF VAs. Every anchor is decoded from the start of its FDE to the FDE's
exact end; `observations.txt` is the output of `verify.py --controls`.

| Rule | #115 instructions | Prior analysis |
| --- | --- | --- |
| The cache is built at startup | both init futures call the constructor `0x2504af0` (`0x2aed998`, `0x2cb8fb8`) with the Ready output of the compute poll | [cache writers](../RE-012-node115-vault-summaries-cache-writers/README.md) |
| Only a different vault count rebuilds it | handler `0x2969340`: `call 0x29b8740` (cached count), `cmp rax, r12`, `je 0x2969615` past compute and update; the count is `[Exchange + 0x15a0]` (`0x2a3677d`) | [cache read](../RE-012-node115-vault-summaries-cache-read/README.md) |
| Creation window | `Utc::now` (GOT `0x64e0990`), floored (`cmovle`), `sub rcx, 0x6ddd00`, `cmovb` | same |
| Filter | `0x294ef80`: tag 1 compares the leader at record +0x5c; otherwise `cmp [record + 0x40], cutoff`, `jae` keeps it | same |
| Record fields | builder `0x2ed78c0`: closed byte +0xb4, `Vault::vault_equity` (GOT `0x64e7920`) as f64 divided by the f64 1e6 at `0x4599a0`, creation date/seconds/nanoseconds +0x80/+0x84/+0x88, address +0x8c, leader +0xa0 | same |
| A missing clearinghouse | `0x2382fa0`: `cmp qword ptr [r12 + 0x1340], 0` before each record; zero panics (`clearinghouses.rs:11:29`) | same |
| Order | the builder walks the same table as leadingVaults: ascending address | [leadingVaults](../RE-012-i11361-leading-vaults/README.md) |
| Body | `0x2eb9880`/`0x2ed7b10`, seven keys, relationship `{"type":"normal"}` for tag 0 | [response](../RE-012-node115-vault-summaries-response/README.md) |

`verify.py --controls` flips one byte at eight places (the `je` condition, the cutoff immediate,
the `+0x15a0` displacement, the `+0x1340` displacement, the closed-byte displacement, the 1e6
constant, the leader-tag compare and the startup call target). Each is rejected.

## Implementation and comparison

- `src/hl-node/src/http_server.rs`: `VaultSummaries` is a server-side cache.
  - It is built from `NodeEngine::vault_summaries` when the server starts.
  - It is rebuilt only when `NodeEngine::vault_count` (`Vaults::len`) differs from the cached
    record count.
  - Records are selected with `select_vault_summaries` and `creation_cutoff` of the wall clock
    `unix_millis(utc_now())`, then written with `write_vault_summaries`.
  - If this engine cannot build the records, it keeps a refusal at that vault count and answers
    500 until the count changes.
  - The clock can be injected through `LocalHttpServer::start_with_clock`.
- `engine::vault_summaries_tests` (main's test). Parts 3 and 4 change vault fields while the count
  stays the same. Each of those checks now starts a server, because under the #115 rule only a
  startup build or a count change would show the change. Every original assertion is unchanged.
- New `engine::vault_summaries_cache_tests`, over loopback HTTP with an injected clock:
  - Four vaults with two leaders, one of them closed. The names cover every escape class and
    include a non-ASCII name. A token-zero spot balance adds total/100 to the equity.
  - Creation times: exactly at the cutoff, 1 ms before it, after the clock, and before the epoch.
  - Exact bodies for no leader, `null`, three leaders and an unknown leader, and after moving the
    cutoff by 1 ms.
  - The count rule:
    - A new cash balance and a position leave the cached tvl unchanged.
    - A fifth vault forces a rebuild, which is refused because of the position. The refusal
      holds after the position is gone.
    - A restart rebuilds with the new balance, with the new vault in address order.
    - Without a Main clearinghouse the build is refused.
- `controls.sh`: three faults in `http_server.rs`, each rejected by the tests:
  - rebuilding on every request;
  - no two-hour window;
  - retrying a refused build at the same count.

## Results and limitations

- `hl-node` keeps answering request 14, now with the #115 refresh rule instead of a fresh build.
- The bodies are compared with the info-api writer and rules, which the cited packets matched to
  #115 by emulation; this packet did not emulate the handler again with hl-node's values.
- #115 panics where `hl-node` refuses (no clearinghouse). The status of a #115 panic is not
  established.
- After a refused build, #115 would serve its own older build; `hl-node` cannot, and refuses.
- Parent vaults, vault positions and lending remain refused at build time, as in main.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0. The ELF is read as data and
never executed; no network.

```sh
p=research/work-items/RE-012-i11361-vault-summaries
python3 "$p/verify.py" --controls | diff - "$p/observations.txt"
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib vault_summaries
bash "$p/controls.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`offline.log` holds the outputs of these commands for this commit.

Next question: is `validator_l1_vote_tracker` only written by actions that hl-node refuses?
The `validatorL1Votes` closure `0x2a59830` passes `[state + 0xb00]` to `0x2666fe0`, which
collects and sorts the 0x130-byte entries at Exchange `+0x4bc8`. The Exchange serializer names
that field `validator_l1_vote_tracker` (`0x548234a` -> `0x56738f0`, key at `0x929867`). The
other references to `+0x4bc8` are in `0x54ca6b0`, `0x54cc2e0`, `0x54cf3c0` (the first and third
are reached from `vote_global.rs` code `0x5397b50`) and in begin_block `0x54a9c70`. They are not
classified yet.
