# RE-010 · Builder fee checks during order preparation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which account and which recipients authorize a builder fee? The Rust
implementation in `src/exchange/src/builder_fees.rs` extends
[perpetual order preparation](../RE-010-node115-exchange-perp-orders/).
It reads the approval writer's map on Exchange in `orchestrator.rs`,
uses the existing reverse alias index and adds the module in `lib.rs`.
The integration tests in `src/exchange/tests/builder_fees.rs` include a
write followed by a check through the subaccount.

| Batch | Check shares | Check recipient | Find owner record | Find approval |
| --- | --- | --- | --- | --- |
| 0x2d417c0 | 0x2d44b30 | 0x2c6eb00 | 0x2b6e2b0 | 0x243c890 |
| 0x59308b0 | 0x5935530 | 0x55ff7c0 | 0x4ef43a0 | 0x4dc0460 |
| 0x59316a0 | 0x59352a0 | 0x55ff610 | 0x4ef43a0 | 0x4dc0460 |

1. After preparing the rows, 0x2d41d66 and its counterparts use the
   reverse index at +0x3ca0, stride 48. The key at +8 maps to +28.
   A miss preserves the user. There is no +0xa18 override here. Offsets
   into the last layout increase by 0xb70 except the common spot index.
2. Fee above 100 returns 0x13a. At 0x2d41f54 the share checker rejects
   more than five rows with 0x13d. An empty list passes. Otherwise it
   inserts the primary builder address in a set, then reads 32-byte
   shares with u64 at +0 and 20-byte key at +8. Zero, addition overflow
   or running total above 100,000 gives 0x13e. A repeated key gives
   0x13f, including a repeat of the primary. No lower bound on the final
   total is enforced beyond the positive increments.
3. At 0x2d44d5e each new share address must occur in some clearinghouse
   user index (+0x60, stride 0x98, key +0x80) or the common +0x3f0
   index (stride 0x70, key +0x58), else 0x140. The primary is exempt.
   OrderAccounts supplies snapshots of these indices.
4. At 0x2d41f7c a missing owner record (+0x888, key +0xe8) gives
   0x139 even at zero fee. A positive fee requires sufficient approval
   for the primary key under +0x80. The leaf has 20-byte keys at +0x60
   and values at +8. The ring paths 0x24c65e0 and 0x57f54e0 use 32-byte
   rows with value at +24. Only a fee strictly above approval fails the
   comparison at 0x2d4248a. Group checks follow authorization.

## Evidence

Change type — non-UI. With Rust 1.95.0 and cached dependencies run

```sh
python3 -B research/work-items/RE-010-node115-exchange-builder-fees/verify.py
(cd research/work-items/RE-010-node115-exchange-builder-fees && sha256sum -c MANIFEST.sha256)
```

[Replay](verify.py) interprets selected instructions from 54 FDEs in
the digest-checked image. It reuses the earlier order replay and models
allocation, release, memory intrinsics, placeholder drops and synthetic
market, account and approval snapshots. The interpreted paths include
hash probing and compact, wrapped and tree lookups. It checks the 52-byte
builder header on success and allocation lifetimes on both exits.
[Records](records.json) include twelve direct calls, imports, function
hashes, lookup counts, mutations and hashes of the streams regenerated
in `work/exchange115/builder-fees`. Only the [independent driver](compare.rs)
and rebuilt dependencies run natively.

[Offline results](validation.txt) — all 4,647 status comparisons agree.
Each layout has 1,549 batches, ten statuses and 365 successes. Cases
include one-bit differences at each byte, owner hits and misses, missing
and empty approvals, share collisions, and simultaneous row, builder
and group errors. All 18 changed comparisons, constants and reply tags
were detected. This covers one input row, small maps, a single approval
leaf, two clearinghouses and zero priority. Bid authorization, fee
distribution, book changes, live state extraction and compiled byte
identity are separate questions. No milestone change.
