# RE-010 #3919 exchange funding promotion tree

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision a0c5fbcccc1530f786690dabdd83e6efac3e3744. MIT harness,
Rust standard library under upstream terms. The settlement-rate-lookup
packet used six uniform ten-key leaves for 65 rows. This measures the
actual topology produced by promotion and checks the subsequent reads.

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3 and
GNU binutils 2.42. Only authored code runs natively.

    p=research/work-items/RE-010-node115-exchange-funding/promotion-tree
    bash "$p/run.sh" > work/tree.log
    diff -u "$p/offline.log" work/tree.log
    cargo test --locked --offline --manifest-path src/node115-base/Cargo.toml --test map_search --target-dir work/i3919/test

## Evidence

Change types: non-ui

Proof of change: The static interpreter starts at ELF VA 0x2dc13a0 with
64 odd keys and distinct NaN payloads. It follows the compact miss through
0x23b9ba0, vector conversion, sort slot 0x64e59b8 and bulk push 0x1cf11a0.
At 0x2dc168c separators are 23, 47, 71, 95 and 117 with leaf counts
11, 11, 11, 11, 10 and 5. The final pair reflects the right-edge repair
at 0x1cf17f9. The new even key with negative zero passes through 0x26deb80
and 0x1c8e630. Ranks 0 through 47 split a full leaf. Ranks 48 through 64
retain the original separators. The probe checks parent pointers and
edge indices and reads the resulting tree directly via 0x4205517 through
the value load or miss exit. The caller register and height setup is
contracted. No synthetic leaf reconstruction between write and read.

Test results: Both optimization levels of the existing L1Map with a
comparison-recording unsigned key agree with 75,102 compared keys across
8,450 queries, 4,225 hits and 4,225 misses. One ring head per insertion
rank, cycling through all 64. Queries cover 0 through 128 and u64::MAX.
Four changed operands alter occupancy, separator payload, split choice
or descent. The split mutant preserves the selected value but changes
the comparison trace. All five map_search tests passed.

Runtime logs: [offline.log](offline.log) records FDE hashes, actual call
sites and destinations, focused bytes, all 65 layouts, trace digest and
mutants. Imported memcpy and memmove use their slot addresses as tokens
for byte-copy contracts. Allocation and release are modeled. No masks,
new compiled byte registration or gate proposed. Unwind, allocation
failure, larger heights and downstream ledger effects remain open. Next
trace the first root split after promotion through multi-level settlement.

At 4e73b1e99ee57e24ce678b9229f5235771720b5e the replay diff was empty.
Unrelated main checks failed at that revision. make verify reported
"Packet file digest mismatch: src/node115-risk-candidate-scan/lib.rs"
and make catalogue-check reported "Stale catalogue: README.md".
Neither path was edited here.
