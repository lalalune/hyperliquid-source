# RE-008 #3928 — mixed withdrawal failures across restart

Does a failed mature withdrawal undo earlier payments, retain its pending
reservation, or prevent a later exact debit for that user?

Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main 45bdeafe4ff102700e1fd6186ba8396f6b380345. Independent MIT Rust.
The supplied lalalune #3928 acceptance checklist remains partially open.
The 550-window count is stale (docs/PROGRESS.md shows 739 for staking).
RE-008-i3928-{jailing-body,lifecycle-body,reward-distribution}-emulation
already cover the three requested entries. The payout test in
src/hl-node/tests/staking_actions.rs restarts at maturity with a payable
row. RE-008-staking-pending-step-3d6b810 covers the preceding summary
iterator. RE-008-node115-staking-identity-batch-1 leaves the debit call
opaque. This packet adds an interpreted internal-tree debit comparison and
a mixed shortfall checkpoint sequence. No hosting API was consulted.

## Replay

From repository root with the authenticated work/index/node-115-fde.tsv,
Python 3.12.3, GNU binutils 2.42, rustc 1.95.0 (59807616e), Cargo 1.95.0
(f2d3ce0bd), Linux x86-64. A cold build can take several minutes.

```sh
p=research/work-items/RE-008-node115-i3928-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
```

The script regenerates filter.log (name, input balances, due rows, paid
rows, final balances, each entry repeated-byte user ID and wei). It uses
tools/x86_115.py with digest verification and a memcmp contract at slot
0x64dfb50. No ELF execution. Cargo runs only the named test against a
temporary copy of hl-node with its lockfile, existing dependencies and
one child test module for private queue access. Relative sibling paths
are resolved back to src. All transient files are under work.
`offline.log` records the test and mutation output.
make doctor passed. make verify initially reported tools/elf_index.py
at bf0aa9064 and passed on the replay revision after main advanced.

## Observations and interpretation

```sh
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c3b790 --stop-address=0x3c3b8d5 "$elf"
objdump -d -Mintel --start-address=0x3d5dfb0 --stop-address=0x3d5e1f8 "$elf"
```

The seed catalogue has no inferred address seeds. The replay checks both
FDE bounds and direct calls from 0x3c3b87f to 0x3d70460 and 0x3c3b8c2
to 0x3d5dfb0. Inside the latter, input advances by 32. The high-bit
sentinel selects tree lookup. Comparisons use 20 bytes at row +8 against
keys at node +0x110, children at +0x1f0, values at +8 with stride 24.
0x3d5e15a subtracts row word zero. Borrow skips the store and output
copy. Exact subtraction stores zero. The returned allocation is reused.
We infer liquid wei and user roles from these accesses and the existing
RE-008-node115-staking-withdrawal-queue packet. The test supplies a root
separator and two five-key leaves directly, independent of map promotion.

For user 6 the sequence 4,7,6 against 10 pays 4 and 6. User 2's 3 fails
before 2 succeeds. The Rust model checks ordered output and all eleven
balances against five interpreted batches including absent users, zero,
and u64::MAX. In-memory substitutions JB to JBE and JAE give different
payment lists. Changing Rust's summary retention threshold from >1 to >2
must lose the later user 9 reservation and fail the named assertion.

## Integration boundary

The Testnet fixture admits withdrawals against sufficient funds, then
injects reduced balances for users 6 and 2 before the first checkpoint.
This synthetic condition tests the drain and makes no reachability claim.
The queue is compared before and after six reloads including 150 seconds,
the two exact deadlines, one nanosecond after each and a final empty drain.
The model uses strict maturity and reservation release from the preceding
queue and pending-step evidence. Only the debit filter was interpreted here.
The four payouts conserve liquid stake plus returned amounts. Pending
counts for failed rows disappear, the future 8 remains reserved and pays
once. Two active stake records, two L1 member IDs and the checkpoint root
are checked across restores. No populated consensus history, spot credit,
epoch transition, block-level finalization error, pending alert, ring
lookup or unwind path is validated here. This is a failed row debit during
withdrawal finalization. The full restart and identity gates remain open.
No compiled window, registry row or gate change is requested.
