# RE-010 #3919 exchange funding map root growth

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4bc6dabc5d65cdedc6cb415478909a543800842a, replayed on
4b5cf70b45d816c037f12897dc2823eba8bea020. MIT probe extends promotion-tree.
Only authored code runs natively. Rust std retains its license.

## Reproduce

From repository root with rustc 1.95.0, Python 3.12.3 and binutils 2.42

    p=research/work-items/RE-010-node115-exchange-funding/root-growth
    bash "$p/run.sh" > work/growth.log
    diff -u "$p/offline.log" work/growth.log
    cargo test --locked --offline --manifest-path src/node115-base/Cargo.toml --test map_search --target-dir work/i3919/test

## Evidence

Change types: non-ui

Proof of change: Prior promotion-tree stopped at height one. Start with
64 sorted multiples of 64 at ring head 31. Interpret the funding insert
destination (ELF VA 0x2bdfcb1 calls 0x2dc13a0, see rate-map-transfer)
through key 7168. At size 112 the root holds 11 keys. Fill remaining
leaf slots just above each lower separator, then insert negative zero
at lower bound + 32 independently on each edge. All 12 cases reach
height two at size 144. This is a constructed full tree, not a minimum
size. The split via 0x2dc1751 → 0x26deb80 → 0x1c8e630 selects at
0x1c8e90d..0x1c8e970 and installs root and height at 0x1c8ecbe.
Edges 0–4 promote 3776, 5–6 promote 4224 and 7–11 promote 4672.
Edges 5 and 6 leave [6,5] and [5,6] internal counts respectively.

Test results: All 16 live nodes per case passed allocation, parent,
index and occupancy checks. The settlement slice 0x4205517..0x4205607
with contracted register and stack inputs matched L1Map in both builds
on 10,860 reads, 1,728 hits including all stored payloads, and 124,049
key comparisons. Five map_search tests passed. Height and right index
store mutations failed structure checks and redirecting the root value
store onto its key lost a hit. Base make doctor and catalogue-check passed.
make verify failed on unrelated src/node115-risk-candidate-scan/lib.rs
packet digest.

Runtime logs: [offline.log](offline.log) includes FDEs, raw bytes,
last case call targets and trace hash. Allocator, free and byte moves
are contracts, with import slot tokens for the copies. No byte comparison,
masks, registration or gate requested. Unwind and ledger effects remain
open. Next test occupied replacement across all three levels.
