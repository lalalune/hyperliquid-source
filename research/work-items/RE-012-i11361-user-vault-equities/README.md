# RE-012 · #11361 · userVaultEquities

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet connects the existing amount, depositor and JSON helpers
to the local read-only `userVaultEquities` handler. The supported case
is a standalone vault with a known Main cash balance, no open position,
no isolated balance and no lending contribution.

## Native observations

1. [Query ownership](../RE-001-node115-integration-20261217/info-query-links/README.md)
   connects request 15 to `0x2a49ce0` and response 18 to `0x2ef8d60`.
   Both guarded paths walk +0x1588 using the same 208-byte deque stride
   and tree iterator (`0x2390bf0`) as [leadingVaults](../RE-012-i11361-leading-vaults/README.md).
   The first and subsequent rows pass the key and value separately to
   `0x29debe0`. Neither loop tests the closed flag. A zero result tag
   skips that row. The collector preserves table order.
2. Each visited vault requires the first clearinghouse (+0x1338,
   count at +0x1340). The state serializer associates the other
   pointers +0x80 and +0x670 with `scl` and `blp`. The reader calls
   [the follower projection](../RE-001-node115-vaults-behavior-followers/README.md)
   at `0x44ab020`. A follower miss yields zero before valuation.
   A hit reads the first binary64 word of the follower and passes the
   vault's stored address (+140) to `0x44a9430`. Mode 2 can add child
   equity. Other modes skip that walk.
3. The [amount helper](../vaults-amount-helper-115/README.md) reads
   Main's +0x60 account map and calls `0x3beb980`. For no positions
   its first result is the signed account base at +72. The spot
   clearinghouse +0x370 address map supplies token zero. On a hit
   `0x44a95b7` reads the first word of the 24-byte value, the total.
   A miss supplies zero. The lending key-set miss at `0x44a9667`
   bypasses the additional term. The unsigned sum is divided by 100
   before saturating addition to the base. The local implementation
   reuses `vaults::amount::vault_amount`.
4. `0x44ab3ea` through `0x44ab46a` convert the signed amount to
   binary64, multiply by the follower weight, discard nonfinite
   products, truncate with saturation and clip negative results to
   zero. The caller at `0x29dec72` omits zero projections before
   looking up the lock. Positive micro-USD are divided by 1,000,000.
5. `0x44acdc0` adds vault lock seconds (+120) to the twelve packed
   bytes at follower +36, falling back to the maximum calendar time
   at `0x4679d0` on overflow. In the supported integral-second domain
   the [withdrawal time calculation](../RE-010-node115-vault-withdrawal/deposit-lock/README.md)
   in `WithdrawDepositor::from_deposit` supplies the same expiry.
   `0x29ded2e` through `0x29ded54` convert to Unix milliseconds, drop
   sub-millisecond precision and clamp before-epoch values to zero.
6. The writer at `0x2ead5a0` emits a JSON array of 40-byte rows. Each
   `0x2ed8510` object writes the map key as `vaultAddress`, the
   projected decimal string as `equity` and an unsigned integer as
   `lockedUntilTimestamp`. These reuse the [address, amount and
   integer writers](../RE-012-node115-vault-summaries-response/README.md).
   `0x2ef9048` sets HTTP 200.

## Scope and tests

The engine represents Main availability with loaded markets. For an
empty vault table the collector needs no valuation. For a nonempty table
the local handler requires Main. Each matching follower also needs the
trading section and a stored vault balance. The local ledger has no loan
supply rows. This implementation excludes lending-enabled and parent
vaults, any child list, positions and isolated balances. It requires the
ordinary packed timestamps and whole-second locks used by local deposits.
Unsupported inputs return the local 500 for the whole query. This makes
no claim about native failure bodies, malformed storage, missing account
defaults, position pricing, native concurrency or binary equivalence.

The checkpoint regression verifies exact loopback bodies with reversed
key insertion, an absent leader, a positive closed row, a fractional
micro-unit and a negative projection. One row combines cash 8,765,433
with floor(1,099 / 100) and weight 0.25, giving 2,191,360 whole
micro-USD. A different held amount and second token distinguish the
selected input. The lock cases cover crossing midnight, the calendar
maximum and negative Unix time. The same fixture checks invalid packed
dates, missing balances, absent trading data, missing Main, an unpriced
second vault, and an unchanged root. The log retains the pre-change
500. No captured program ran and no keys or chain access were used.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0. The static
replay checks the whole ELF digest, FDE decoding and selected operand
and branch relationships, logs bytes without masks and rejects 29
one-bit changes to decoded instructions in memory. From the root run

```sh
set -eu
q=research/work-items/RE-012-i11361-user-vault-equities
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-node115-integration-20261217/info-query-links/verify.py | grep -w userVaultEquities | diff - "$q/route.tsv"
python3 -B "$q/replay.py" | diff -u "$q/observations.txt" -
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test agents --test info_request --test info_state --test delegations --test margin_table --lib
cargo test --offline --locked --manifest-path src/vaults/Cargo.toml --test deposit_lock_115 --test follower_equity_projection_115 --test indexed_amount_vectors_115 --test relationship_equity_helper_115
```
