# RE-011 #3922 Array visitor growth, ownership and first error

evm-rpc, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 989d665b6bf56d0d1cff0bdaa12b744fb720b766. Extends
src/node115-raw-hex-decoder/src/buffer.rs with existing Cargo.lock.

## Reproduce

From the repository root, pinned rustc 1.95.0 Linux x86-64, versions
and full disassemblies in offline.log. Only local Rust probes execute.

    p=research/work-items/RE-011-evm-raw-forward-115/array-buffer-growth
    python3 "$p/check.py" >work/array.log && cmp work/array.log "$p/offline.log"
    python3 "$p/../string-buffer-words/check.py" >work/string.log && cmp work/string.log "$p/../string-buffer-words/offline.log"
    cargo test --offline --locked --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922/test

## Evidence

Change types: non-ui

Proof of change: Previously spare capacity was a synthetic descriptor input. At ELF VA 0x1702da3 the parser calls [0x16ef140,0x16ef30d). Each successful item from 0x1705750 checks length against capacity. Equality reaches call r13 at 0x16ef1cd via GOT 0x64df688. The complete [0x141e080,0x141e0db) doubles capacity, choosing eight below nine, and calls [0x141e0e0,0x141e162). Its nonzero allocation and reallocation edges resolve to 0x6355830 and 0x635a7a0. Text offsets are VAs minus 4096.

Runtime logs: offline.log includes all three FDEs. The end path at 0x16ef207 selects shared storage on unequal length, including lengths one and nine. Eight uses a full buffer. Error at 0x16ef1d2 writes only zero and the item error pointer, then calls 0x635de30 with capacity if nonzero. Allocator roles inferred from registered jemalloc symbols. Rows give length, capacity, table, pointer parity, output length, owner (tag reduced to parity or label 88), shared flag and failure release size (zero for none).

## Implementation and comparison

Test results: Both opt 0 and 3 matched 1056 success/error pairs each. All lengths through 1024 plus boundaries through 1048577. Checks distinguish exact reservation, shared at eight and stale release at nine. A panic iterator guards against consuming another item. Four Cargo tests passed and string-buffer-words log reproduced.

Two opt 3 builds of edge.rs give identical sequence disassembly. The load into r14 at +0x58 has GOTPCREL at +0x5b naming the same grow_one as node115-std-141e080. The equality path calls r14 at +0xac. Rechecked the existing linked helper against all 91 target bytes without masks and rejected all 91 single-site bit changes. This connects one compiled call role. The wrapper has a different input ABI and no visitor identity claim.

## Results and limitations

No new window or gate. Deserialized item results, successful allocation and the pinned Vec growth policy are premises. Release size models the observed argument, with local Vec drop handling actual cleanup. No emulation, OOM, unwind, or live allocator equivalence. Next trace the delimiter and byte parser's exact writes into the item slot at stack +0x28.
