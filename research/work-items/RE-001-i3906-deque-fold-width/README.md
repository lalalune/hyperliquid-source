# RE-001 / #3906 — Clone fold element width

Linux x86-64 node #115, foundation / rust-alloc, 3b0a9ae6b0. Target
SHA-256 in records.json. All addresses are ELF virtual addresses.
RE-001-node115-deque-row-try-fold registered the 612-byte try_fold
and kept the 654-byte fold as a comparison. This probe adapts that
Row model and uses the RE-001-i3906-nested-row32 allocator instead of
the external Jemalloc crate. The two unplaced sections agree exactly
with the earlier build. Only the second function is registered here.

The clone at 0x24f2b90 first calls 0x251a960. Two subsequent alternatives
at 0x24f2e79 and 0x24f2eaf call 0x2516380 with iterator state at rsp+96
or rsp+144 and the adapter at rsp+56. Both continue at 0x24f2eb4.

Keeping the outer row at 48 bytes and narrowing the inner elements from
eight to four bytes preserves the complete 654-byte length and all eight
field offsets. It changes the scale of the two allocation sizes at +137
and +437, the two empty pointers at +194 and +497 and the two alignment
arguments at +627 and +641. This supports the width independently of
the loop size. The type and meaning of the prefix remain unresolved.

622 bytes match directly, including every byte outside compiler fields.
The verifier checks the two malloc and memcpy pairs, the enumerate.rs
location, overflow path, both allocation error transfers and one mutation
per byte. The compiler location name drops its LLVM suffix in the record.
No target or probe code runs. The adapter's counter initialization is a
separate boundary for further study.

From the repository root with Python 3.11+, Capstone 5, indexed node115
and Rust 1.95.0 for x86_64-unknown-linux-gnu run

    python3 research/work-items/RE-001-i3906-deque-fold-width/verify.py
    PYTHONPATH=tests python3 -m unittest test_deque_fold_width_115
