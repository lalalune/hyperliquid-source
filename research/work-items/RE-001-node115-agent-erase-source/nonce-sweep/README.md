# RE-010 #3914 · l1-shared nonce sweep

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b371adfde7e2c0a7b14666d12ec0ba66d2abedb8. From repository root run
`bash research/work-items/RE-001-node115-agent-erase-source/nonce-sweep/replay.sh`.
Offline only. See offline.log for versions, hashes, FDEs, linked VAs,
raw bytes and historical comparisons. No captured code executes.

## Caller and state

Admission previously retained even a failed first attempt's empty ring
until explicit agent cleanup. On the taken maintenance path in 0x2bdf8f0
the caller converts exchange +0x60 packed date to Unix milliseconds
(ordinal bits 4..12, signed year, Gregorian cycles, truncated nanos),
clamps negative values to zero and subtracts 172800000 with borrow
clamped to zero. Slot 0x64e7908 passes this in RDX independently of RCX.
0x3be7fc0 spills it at +0xf8, passing its address to 0x3ed33f0 for
tracker +0xd8. The latter dispatches to 0x3d97890 on 64-byte rows.

Both loops compare the unsigned front against that floor and advance
only below it. Exhaustion drops the row. After the first hole the
second loop copies each survivor forward unchanged apart from deque
head and length. This is stable compaction, unlike pending swap removal.
The independent Rust implementation shares the admission clock conversion
and drains logical prefixes. It leaves the trigger and other maps to callers.

## Comparison

check.py reads the subtraction and both normal-head branches from file
offset VA minus 4096, modeling the surrounding loops. Python calendar days
provide an independent clock reference. Flags masked out by the caller
are zero in these synthetic words. The 384 comparisons cover 3072 rows
including empty, equality, high bit, pre-epoch, leap and intentionally
unordered controls. Inclusive pruning changes 356 cases and filtering
every stale element changes 240. The integration test uses a decoded
time and actual admission rejection. The full previous admission replay
also passed. No physical ring allocation, hash rebuild, two-build byte
comparison, relocation closure, normalization or gate claimed. Next
connect the owner filter and expiry collection to this final pass.
