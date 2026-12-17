# RE-012 · #11361 · Main clearinghouse perpDexStatus

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which stored value answers `{"type":"perpDexStatus","dex":""}`?
The existing local trading ledger retains the clearinghouse's signed
aggregate separately from all user balances and fee counters. This
change reads it for the configured Main DEX. The reply for a restored
aggregate of -122 is HTTP 200 with `{"totalNetDeposit":"-0.000122"}`.

## Observations

1. Request slot 38 names `perpDexStatus`. Entry 38 at `0x600060`
   reaches `0x297690d`. The first poll uses the +24 method of
   `0x6441a88`, and resume 35 rejoins at `0x2974369`. The empty name
   passes the length check in `0x2968b40`. The +24 methods of
   `0x6442e30` and `0x6442b80` lead to `0x29826c0` and `0x2979680`.
   The latter calls `0x29c0bf0`. Both reader calls at `0x29c0c7b`
   and `0x29c141c` target `0x2a50930`.
2. Both guarded paths supply the state at +0xb00 and registry offset
   +0x1330 to the [Main resolver](../RE-012-i11361-main-perp-dex-limits/README.md)
   `0x446af70`. For a zero-length name it checks the registry count,
   returns the first clearinghouse pointer at result +8 and sets
   success tag 0x1a2. Only a successful resolution reaches the reads
   at `0x2a50aa3` and `0x2a50bd7`. Each applies `cvtsi2sd` to the
   signed 64-bit value at clearinghouse +0x4a8, then `divsd` with
   binary64 1,000,000 at `0x4599a0`.
3. A second connection to this field appears in the vault deposit
   movement. `0x44aed99` reads +0x4a8 for subtraction from the global
   balance, and `0x44aede2` reads the same slot for the addition. Both
   writes target +0x4a8. The existing Rust `vaults::deposit::MoveState`
   reads and returns `global_balance` through the action dispatcher's
   `vault::State::aggregate`. The local `Trading::load` and
   `Trading::store` transfer that field to and from `Trading::aggregate`.
   Its existing checkpoint encoding stores the signed value independently
   of `fee_value` and `zero_fee_volume`.
4. On success the ready result becomes HTTP response tag 40 at
   `0x29753bf`. The writer dispatches via `0x642598[38]` to `0x2f01492`
   and passes the binary64 payload to `0x2efc6f0`. This calls
   `0x2f15560`, an object with one field, `totalNetDeposit`.
   `0x2ebfd30` tails into the [quoted decimal writer](../RE-012-node115-vault-summaries-response/README.md)
   `0x2edf980`. The same formatter at `0x44a61d0` uses ten places,
   trims trailing zeros except one after the point, and normalizes
   negative zero. The status word at `0x2efc9d8` is 200.

## Implementation and limits

The read-only HTTP branch uses `Trading::total_net_deposit`, the local
decimal formatter and the existing `PerpDexStatusSnapshot` serializer.
The supported scope requires an explicit empty name, at least one loaded
market to establish Main and the trading section to supply the aggregate.
The latter two guards describe local state availability. An unknown
name or incomplete state retains the local unsupported 500. A missing
or mistyped name is rejected by the existing decoder with 422. No
native failure body, additional DEX, aggregate update coverage, complete
poll lifetime or binary equivalence is claimed.

The loopback test restores a checkpoint with different aggregate,
fee and user balance values. It checks exact JSON and unchanged state
roots after the initial query and seven boundary cases. This includes
i64 minimum and maximum, where binary64 conversion affects the decimal
digits. It separately tests unknown names, malformed requests and each
missing portion of state. The log preserves the original 500 before
the handler was added. No captured program ran, no keys were used and
no chain was contacted.

## Replay

The static replay pins the whole ELF, checks FDE decoding and selected
branch, relocation and operand facts, records bytes without masks,
derives boundary expectations, and rejects 26 one-bit operand changes
in memory. Linux x86-64, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0.
Run at the repository root.

```sh
set -eu
for name in limits status; do
    q=research/work-items/RE-012-i11361-main-perp-dex-$name
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    python3 -B "$q/replay.py" | diff -u "$q/observations.txt" -
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test agents --test info_request --test info_state --test delegations --test margin_table --lib
```
