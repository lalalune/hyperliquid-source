# RE-004 #3913 — fee worker list to stable owner reduction

Fees, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f5820bccfd37701ccb55e4a24e1f69c68c6cc835. Static offline only.

## Reproduce

From the repository root with tool versions in offline.log

```sh
p=research/work-items/RE-004-node115-fee-tier-selection-115/worker-list-reduction
python3 -B "$p/replay.py" >work/feejoin24.repeat
cmp work/feejoin24.repeat "$p/cases.txt"
rustfmt --edition 2024 --check src/node115-fees/src/selection/driver.rs src/node115-fees/tests/group_settlement.rs
CARGO_TARGET_DIR=work/fee/build cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Runtime logs: cases.txt records ELF VA FDE bounds, start VA and bytes of
each selected slice. Data lines give worker vectors separated by slashes
(digits select daily-ledger-settlement user_key, dash means empty list),
returned capacity and surviving zero-based input indices. Each record
pointer identifies one input even if owners coincide. offline.log gives
digests and Rust results.

The call at 0x54c7e6c passes the result address at driver RSP+0x228 to
0x5b33d50. The synthetic worker return at 0x5b33e02 supplies head, tail,
count. Each 40-byte node holds a vector header and two links as observed
at 0x5b35c46..0x5b35c9e. The sum at 0x5b33e42 walks +0x18 links and
reads +0x10 lengths. Nonzero totals reach 0x5b3406e with stride 48 and
alignment 8. The initial reserve at 0x5963a10 chooses max(total,4) for
this stride (0x5963a3f..0x5963a5e). Empty output keeps capacity zero.

The interpreter checks the release sequence of nodes and backing vectors
and every copied byte after the 0x5b33f56 calls through slot 0x64df508.
The returned header reaches 0x4dbfd70 at 0x54c7e7c. At 0x4dbfda1 the
same allocation holds the survivors. In 212/1 these are indices 3 and 2.
Changing the shift immediate at 0x5b33f4e to 3 fails the byte check.
Changing 0x5b2e1bd to 0x75 retains indices 1 and 2 instead.

## Implementation and comparison

Proof of change: src/node115-fees/src/selection/driver.rs previously
required a flat vector. RefreshGroup::reduce_workers accepts vectors
in list order, reserves once, moves the groups and applies one stable
reduction. tests/group_settlement.rs identifies record vectors by unique
synthetic state and day and compares retained groups and capacity.

Test results: 190 Rust tests passed, including 15 list cases from zero
through 86 groups, sizes 1 through 5, both sort paths and cross-worker
duplicates. Repeat interpretation matched the recorded output.

## Results and limitations

Scope starts at 0x54c7e41 and stops after the shared reduction. Pool
lookup and worker return are fixtures. Allocation and libc use the
daily-ledger-settlement model, PAND follows group-settlement. Rust
projects owned vectors, excluding node layout, link corruption, OOM,
panic and destructor identity. No compiled windows, masks, relocation
closure, registration or gate claimed. Next determine which worker list
is spliced first at the split return inside 0x5b359e0.
