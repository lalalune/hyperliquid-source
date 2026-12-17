# RE-010 #3919 exchange compact account ledger and residual writeback

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dd239635f4e915df1c266a1d7c4c50b98dfb863a. Offline MIT code.

## Reproduce

From repository root with cached locked dependencies, Python 3, binutils
and rustc 1.95.0. The interpreter reads the ELF as data.

    p=research/work-items/RE-010-node115-exchange-funding/compact-ledger
    bash "$p/check.sh" > work/compact.log
    cmp "$p/offline.log" work/compact.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    rustfmt --edition 2021 --check src/exchange/src/funding_settlement.rs src/exchange/tests/compact_funding.rs "$p/compare.rs"

## Evidence

Change types: non-ui

Proof of change: The ledger at base (funding_settlement.rs SHA-256
658c8141118d9001bd995eaab4f133cb8187dbaf93e6b79eae499297f52a43e2)
only accepted tree positions. CompactFundingLedger now calls settle_compact
on the actual deque and shares filtering, reduction and adjustment with
FundingLedger. The winning key is looked up in the same logical deque.
The input contract requires ascending unique keys. Both representations
preserve the earlier candidate on ties. No intermediate tree copy.

[probe.py](probe.py) reuses the [parent interpreter](../settlement.py).
At ELF VA 0x391419a the mapper calls 0x4205370. The wrapper at 0x44770f0
consumes the interpreted rows via the parent scheduler contract. The
residual call at 0x44776fd reaches the compact lookup via 0x4203d2e.
Check the actual pointer at 0x4203e80 against the account head plus the
winning index modulo five. Trace both debit destinations and the size
update at 0x4203fdc. Five live keys with one zero size keep the record
count within the parent's first allocation. Other allocator, hash, sort,
logging and leverage assumptions are inherited.

Test results: Both profiles match all 60 batches (648 records, 13 filtered
batches and 57 adjustments including 29 isolated). All 25 head and asset
combinations reached correction, 20 corrections in the second slice.
Changing the mode test or either subtraction changed results. The first
Rust fixture used deque rotation which cancelled the desired head shift
and failed the split assertion (0 versus 1). Rotating the contiguous
slice before moving the head now verifies the split before and after
settlement. Case 24 is pinned in compact_funding.rs. All 13 focused tests
passed per profile.

Runtime logs: [offline.log](offline.log) records versions, input hashes,
FDEs, call bytes, raw input and result rows in the parent comparator
format with zero-based case number prepended to inputs. Output starts
with total, saturation count, chosen user and asset, record count, followed
by records, balances, accumulators, size totals and touched set.

## Build blocker and limits

Initial cargo build --locked --offline --manifest-path src/exchange/Cargo.toml
failed because Cargo could not update the lockfile with --locked. Base lock
5f7400d10bc702892e36848fb42b054f8c7bce8227ad02ab6e77c2b09a5b1ad7
lacked the path dependencies of latency-ema-projection added in 41190e80a.
Confirmed the diff in an ignored copy, then ran cargo metadata --offline
--manifest-path src/exchange/Cargo.toml --format-version=1. Only existing
checkpoint-clock-text and vendored zmij paths and their resolution changed.
No manifest or registry version changes. Locked builds now succeed.

No code identity, masks, new windows or gate requested. The clearinghouse
still defaults to tree accounts. Mixed stores, promotion during updates,
parallel scheduling and failure order across unsorted users remain open.
Next trace a compact-to-tree transition followed by residual selection.
