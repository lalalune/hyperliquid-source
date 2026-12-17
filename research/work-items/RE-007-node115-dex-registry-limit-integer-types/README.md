# RE-007 #3920 · Integer types of the HIP-3 limits

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which integer type does each `Hip3Limits` field have? The JSON decoder
`0x1f17dc0` reads the six fields in order on its array path. Each read calls a
reader whose error text names its type:

| Field | Reader | Text |
| --- | --- | --- |
| first four limits | `0x1d772e0` | `u64` |
| `daily_px_range` | `0x1e3e440` | `a nonzero u64` |
| `max_n_users_with_positions` | `0x1d77620` | `usize` |

`0x1e3e440` sends a parsed zero to the `invalid_value` path at `0x1e3e540`.
`Hip3State` (`0x1e53280`) reads its only integer, `n_reserve_deployments_used`,
with the `usize` reader.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Field records](records.json), from control flow between element reads.
- Runtime logs: [Static analysis and Rust tests only](offline.log). No node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-limit-integer-types/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml
```

## Change

`Hip3Limits::daily_px_range` in `src/dex-registry` is now `NonZeroU64`. It was
`u64`, and two `src/exchange` test fixtures used 0, which the node cannot decode;
they now use 1. Encoded bytes are unchanged. The two `usize` fields stay `u64` in
the crate, which has the same range on this target; only the error text differs.

## Packet repair

The identity-batch-4, 5 and 6 records stored compiler symbol hashes, which depend
on the checkout path, so their verifiers failed in any other checkout. The
records now omit the hashes. All three were replayed from a second path. The
compiled bodies and byte counts did not change.

## Limits

The field order is the declaration order established by the encoders
(`0x2bc1190`). The decoders themselves are not byte-matched. The meaning of
`daily_px_range` and any check made outside this decoder are not established.
