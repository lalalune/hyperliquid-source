# RE-012 #11358 · Spot balances on named-state restart

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f21ddfa65a200637c20c967d3b3f094971c1c741. Components
`node-runtime`, `abci` and `info-api`. Addresses are ELF VAs.

## Missing state

The named checkpoint already decodes the token specifications and the
three spot balance words. Starting hl-node from that file kept the set
of account keys but gave every account an empty balance map. The named
writer continued to update holds in its order state. As a result, a
correctly exported file could coexist with an empty balance reply.

## Observed on #115

[verify.py](verify.py) reads the synthetic
[orders.rmp](../RE-012-i11358-state-file-cancels/orders.rmp) with SHA-256
`db10d82fe39d0f03866a2fa0e1ea9ed60cc51c90b5a7fad99e3656f3a08df63c`.
It uses the existing [cancellation model](../RE-012-i11358-state-file-cancels/README.md)
and its instruction interpreter. The named reader and restore at
0x422e674 and 0x3c2e860 feed the writer at 0x5480950. Before any action
the complete file must round-trip. The replay then cancels the order
with client ID 1 on asset 10,000 through 0x54848e0 and calls 0x2bf9910
for the account whose orders come due. It records the writer output
at each stage. The clock and admission inputs are supplied by the
earlier model. The capture is never executed.

[balances.tsv](balances.tsv) contains eleven token rows at each of the
three stages. All four totals in this table stay at 1,000,000,000,000.
The values below are holds in the token's smallest units.

| Account | Token | Start | Client-ID cancel | Scheduled removal |
| --- | --- | ---: | ---: | ---: |
| 0x23 repeated | USDC | 2,910,000,000 | 2,910,000,000 | 2,910,000,000 |
| 0x23 repeated | SPT | 50,000,000,000 | 30,000,000,000 | 30,000,000,000 |
| 0x91 repeated | USDC | 4,900,000,000 | 4,900,000,000 | 0 |
| 0x91 repeated | SPT | 200,000,000,000 | 200,000,000,000 | 0 |

The ask with ID 120 has 20,000 of 50,000 lots left. Its release is
20,000 × 1,000,000. The scheduled bid releases 100,000 × 49,000
and the scheduled ask releases 200,000 × 1,000,000. Changing entry
notional from 30 to 31 in one other account changes only that word of
the recorded balances in each snapshot.

## Implementation and comparison

`state_start::ledgers` carries the token name, size and wei decimals,
total, hold and entry notional into the existing spot sections. It
retains accounts without balances. The order state queues changed holds
as cancellations happen. A successful block drains those updates into
the spot ledger before commit. The cumulative record of released tokens
still belongs to the named writer. No new bytes are added to the local
ledger format and no new action types are admitted.

[The integration test](../../../src/hl-node/tests/state_file_start.rs)
checks the engine's projection against both the typed checkpoint and
the interpreted balance rows. It runs uninterrupted and restarted
engines and still compares their roots and complete exported files.
The first block only touches perpetual orders. The second cancels by
client ID. The third reaches the scheduled removal. The test also
checks the exact local `spotClearinghouseState` responses after reopening
the directory following each block, using the original
[reply format](../RE-012-i3929-spot-state-reply/README.md).

[Offline runs](offline.log) include the original empty balance failure
and four independent mutations. Using the hold as the total, zeroing
the entry, omitting hold updates or using size decimals for the unit
each failed the comparison. With those changes reverted, all 16
integration tests passed. The standalone library run hit the existing
ledger prefix assertion tracked in #56991. The combined run in the
log includes that repair and the three listed action changes.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Rust 1.95.0
and the pinned inputs available offline, run

```sh
p=research/work-items/RE-012-i11358-restored-spot
sha256sum -c "$p/MANIFEST.sha256"
unshare -Urn python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
unshare -Urn bash -ec 'ip link set lo up
  export TMPDIR=$(mktemp -d /dev/shm/spot-XXXXXX)
  cargo +1.95.0 test --offline --locked --message-format short --manifest-path src/hl-node/Cargo.toml --test state_file_start --test info_state --test orderbook_and_spot_api --test offline_server_and_state_api --test state_file_cli_115 -- --test-threads=2'
```

The local HTTP tests and peer fixtures run in an isolated network
namespace. The existing fixtures use synthetic signature bytes and
require no keys.

## Limits

The file is synthetic. The comparison covers ordinary balances, including
holds of partly filled orders. It does not address portfolio margin,
outcomes, EVM escrows, unrelated spot metadata, raw code identity or
a recorded production checkpoint. Local checkpoints made by older
reconstructions could omit the amounts. They retain their original
behavior and do not infer missing balances. No gate change is requested.
Next, verify which additional spot metadata is needed to serve the
combined metadata and balance responses from a named checkpoint.

## Retrying a rejected batch

The block executor restores its ledger snapshot on error. The original
hold helper itself drained the queue before validating the later rows.
On a missing balance it could consume changes and leave earlier balances
updated. The helper now checks all token conversions and required rows
before starting the drain. It preserves update order, including repeated
changes to one token. Membership-only local ledgers keep the same
behavior.

The regression in [orders.rs](../../../src/hl-node/src/state_start/orders.rs)
removes a later balance, checks the entire balance map and queue, restores
the row and retries. It checks the resulting holds, totals and entries
and also covers a membership-only ledger. Run it from the repository root
with

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib a_missing_later_balance_keeps_the_entire_hold_batch_for_retry
```

The review validation in [offline.log](offline.log) used an isolated
Windows Rust test build because the Linux environment would not start
new commands. It compiled the changed method, Orders construction, hold
release, the regression, the actual spot clearinghouse module and the
typed state-file codecs. A second local case obtained the batch from
the partial and scheduled orders. The Linux runs above were made on
5ca732322 before this follow-up. The bad local ledger is a consistency
control, with no claim about a #115 retry policy for malformed files.
