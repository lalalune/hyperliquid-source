# RE-004 #3913 builder balance before approval mutation

Fees and volume, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ecd82e08251aa732c51c72c6913a2babfc8b572b. Independent MIT Rust under
src/node115-fees. See sibling builder-count for the earlier writer repair.

## Evidence

Change types: non-ui

Proof of change: The existing capped writer accepts a valid positive rate at
count ten regardless of balance. BuilderFeeRegistry::approve_with_balance
now resolves the first DEX builder row, computes the first signed summary
word and gates the same writer. The engine still calls the inner writer.
The dispatch crate uses externally supplied summaries. Neither was edited.

Runtime logs: offline.log includes linked ELF VAs, FDEs, RELATIVE bindings,
selected instruction bytes, tool versions and hashes. B lines give count,
signed seed and resulting hex status. Grid rows give frozen index, actual
and expected first signed contribution. None means arithmetic panic.

Test results: 90 tests passed per profile. Both builds matched 185 returns
and 95 panic outcomes from the frozen vaults-base-conversion-115 mode 1
amount grid. Clearing tags changed 72 returning results in each build.
18 gate cases per profile distinguish signed and unsigned comparison,
equality, early rejection even at eleven and builder versus user. Tests
also exercise zero bypass, absence, wrapped rings, internal tree separators
and order-dependent saturation. Only the table_fold.rs visibility hash
changed in spot-base and spot-collection after replay.

## Observations and interpretation

At 0x55f43ba zero goes directly to 0x55f4471. Otherwise state +0x7d0
must be nonzero and +0x7c8 supplies the first DEX. The fourth argument
(16+4 bytes) selects the +0x60 map through 0x4716be0. The initialized
miss object at 0x64fda80 has zero length and zero seed per 0x44e9f40.
The two ones at 0x55f4443 and 0x55f4448 include tagged entries and select
mode 1. The summary at 0x3beb980 starts at row +0x48, takes key modulo
10000, selects a 96-byte record from DEX +0x148 and passes +32 to
0x448b800. Its signed product gains a saturating offset only for tag one.
The first accumulator saturates separately per entry. See the frozen
vaults-base-conversion-115 packet for full operand and jump table records.

Signed JG at 0x55f4468 requires more than 99999999. Failure writes 0x138.
At 0x3c1a510 the user entry precedes zero removal and unsigned JA above ten
precedes key lookup. Replacement and insertion both fail at eleven. The
builder-count/trace.sh replay matched, including +24 replacement, insertion
increment and deletion decrement. No change to the existing inner guard.

## Replay

From repository root with the checked-in Cargo.lock and GNU binutils 2.42.

```sh
p=research/work-items/RE-004-node115-fee-trial-referral-rewards/builder-summary
bash "$p/replay.sh" | cmp "$p/offline.log" -
bash "$p/../builder-count/trace.sh" | cmp "$p/../builder-count/trace.txt" -
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml
cargo test --offline --locked --release --manifest-path src/node115-fees/Cargo.toml
make verify catalogue-check
```

Only successful coherent snapshots and prevalidated decimal inputs are
modelled. Tree traversal assumes valid links. No units, other output lanes,
overflow diagnostics, panic ABI, lazy synchronization, outer authorization,
compiled identity, masks, registration or gate claimed. No captured execution.
Next apply the same signed projection at 0x560f2de.
