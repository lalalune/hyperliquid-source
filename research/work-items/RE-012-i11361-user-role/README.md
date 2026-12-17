# RE-012 · #11361 · Vault and sub-account roles

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
For a fresh `userRole` lookup after a reverse agent miss, which ledger
wins, and how are positive results written? This extends the
[agent trace](../RE-012-i11361-agent-role/README.md), including its
request path, call to `0x2b7cdb0`, response variant 33, HTTP 200 and
lowercase address writer. All addresses below are static virtual addresses.

## Observations

* The wide state serializer at `0x5481900` selects +0x1588 for
  `0x5673e00` (`vlt`) and +0x47c8 for `0x5677f60`
  (`sub_account_tracker`). The latter reaches `0x4d6e720`, whose
  two fields are `user_to_sub_accounts` and `sub_account_to_master`.
  It adds 0x48 before serializing the latter, placing it at +0x4810.
* At `0x2b7cde7` the agent miss reaches the vault check. The overflow
  flag in subtracting the first word from zero selects the tree path
  only for the high-bit sentinel 0x8000000000000000. The serializer
  compares the same word to that sentinel. The tree reads its count
  at +0x8ce, keys at +0x7f0 and child links at +0x8d0. A zero comparison
  leads to tag 3 at `0x2b7cf0f`. Empty root and exhausted height join
  the next lookup via `0x2b7cf1b`.
* The other path calls `0x24cd450`, a lookup over up to two spans with
  0xd0-byte stride. An empty span returns 1. A match returns 0 and
  selects tag 3 at `0x2b7cf08`. Both paths compare only the 20-byte key
  using `memcmp` through `0x64dfb50`. Neither reads a closed flag,
  leader or depositor to determine this role.
* After both higher priorities miss, the reverse sub-account map at
  +0x4810 supplies its count from +0x4820 and entries from +0x4818.
  One entry compares the queried key to bytes 8 through 27 of the row.
  Multiple entries use `0x4717440` and `0x3ed25b0` followed by an index
  bounds check. Both hits reach `0x2b7cfbb`. The stride is 3 times 16.
  Row bytes 28 through 47 become result bytes 1 through 20, followed by
  tag 4 at byte zero. Empty, unequal singleton and indexed miss all
  reach `0x2b7cfde`, the count of the distinct `ust` map at +0x14d8.
* The role writer at `0x2ee27b0` dispatches via `0x64230c`. Tag 3
  selects descriptor `0x6461340` and closes after the first field,
  yielding `{"role":"vault"}`. Tag 4 selects `0x6461368`, advances
  the payload by one byte and invokes `0x2ebd950` for `data`. The nested
  object at `0x2ee2c00` calls the shared `0x2ec45d0` writer with
  `master`, yielding `{"role":"subAccount","data":{"master":"0x…"}}`
  where the address has 40 lowercase hex digits.

## Applied scope

`NodeEngine::user_role` reads the existing reverse agent map, vault
keys and sub-account owner in that order. The local checkpoint stores
each owner's children and rejects duplicate child addresses on decode.
`SubAccounts::owner` scans those rows to supply the same logical
reverse mapping. This assumes internally consistent indexes. Ledger
updates, encoding and state roots are unchanged. The HTTP handler
only returns the three proven positive responses. The engine lacks
the independent `ust` table. A miss retains the local unsupported 500
without claiming that result for native `user` or `missing`. Spot and
perp balances cannot establish `ust` membership from this trace.

The Rust test persists and restores synthetic ledgers, checks exact
loopback response bodies for an agent also listed as a vault and child,
open and closed vaults (the latter also a child), and three children
belonging to two masters. Leaders, a depositor, both masters and an
absent key stay unsupported. A final root recomputation checks for
mutation. Overlaps test order without assuming these cases can be
created through actions. The pre-fix vault query returned 500.

These are static findings and local reconstruction tests. The replay
uses full FDE ranges to decode selected sites, records raw bytes and
SHA-256 without masks, and rejects 30 independent one-bit changes to
in-memory instruction operands. It checks selected branch and data
relationships. It does not establish every helper path, cache or race
behavior, corruption recovery, binary equivalence or a completion gate.
No captured program was run, no keys were used and no chain was contacted.

## Replay

From the repository root with Python 3.12.3, Capstone 5.0.7 and Rust
1.95.0 on Linux x86-64, run the following. The log records the original
negative result and focused positive results on the implementation.

```sh
set -eu
for name in agent-role user-role; do
    dir=research/work-items/RE-012-i11361-$name
    (cd "$dir" && sha256sum -c MANIFEST.sha256)
    python3 -B "$dir/replay.py" | diff -u "$dir/observations.txt" -
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test agents --test info_request --test info_state --test delegations --test margin_table --lib
```
