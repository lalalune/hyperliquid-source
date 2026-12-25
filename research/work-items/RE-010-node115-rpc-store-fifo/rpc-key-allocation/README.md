# RE-011 #3922 — shared allocation step of the two RPC retention queues

Component evm-rpc, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source revision f75d56129dac402e323df9beddc25186d5e9eb1e.
Static call attribution plus a bounded Rust comparison.

## Reproduce

From root on Linux x86-64, Python 3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 LLVM 22.1.2. Only the independent Rust tests run.

    d=research/work-items/RE-010-node115-rpc-store-fifo/rpc-key-allocation
    python3 -Bu "$d/replay.py" > work/allocation.log
    diff -u "$d/offline.log" work/allocation.log
    sha256sum -c "$d/MANIFEST.sha256"

## Evidence

Change types: non-ui

Proof of change: The adjacent rpc-key-growth replay first reproduces the
38-byte grow_one mismatch. multi.rs combines the same two Store::insert
instantiations with deque insertion for the existing transaction and block
row types in src/node115-rpc-store-fifo. Both Store calls in this object
lead to one deque growth symbol, then to the same grow_one. The two row
types give same-size negative controls. No source or Cargo.lock changes
in the crate. These exercises do not imply the native map uses Rust's
BTreeMap exclusively.

Runtime logs: offline.log retains the original and placed bytes, section
identity, calls, relocation fields and controls. Original ELF VAs. The
transaction and block paths via 0x57fed30 and 0x5800210 bind slots
0x64e4fe8 and 0x64e5108 to [0x5962b60,0x5962bc4). At 0x5962b86
and 0x5962b8c the call arguments are alignment 1 and stride 32.
The direct call at 0x5962b95 reaches [0x5963650,0x5963739). On
success the pointer and capacity are stored at +8 and +0. Failure
calls through 0x64df498 to 0x141e264.

The latter allocation routine at 0x5963650 checks multiplication and
layout bounds. For successful nonzero growth with alignment 1, old
capacity zero selects 0x5963701 via 0x64df480 to 0x6355830. Nonzero
old capacity selects 0x59636cb via 0x64df588 to 0x635a7a0. These are
inferred allocation and reallocation roles. All four indirect calls
and RELATIVE destinations are recorded, including alternate alignments.

## Implementation and comparison

Test results: Two identical mixed objects using rustc --edition=2024 -O
-Cllvm-args=-inline-threshold=100 --crate-type=lib --emit=obj. This
threshold is an experimental choice among multiple inlining settings,
not a recovered build flag. Both deque FDEs still match after placement.
The shared grow_one matches 95/100 before and 100/100 after placement.
No masks. PLT32 at +54 targets the finish_grow section. GOTPCREL at +96
targets the error slot. Both addends are -4. The initial replay compared
the section symbol name to its section name. The symbol is unnamed, so
replay verifies STT_SECTION, value zero and the exact section index.
Shifting either call binding fails, as do both 40- and 408-byte row
specializations. Both prior Rust tests passed.

## Results and limitations

The three distinct FDEs total 381/404 raw and 404/404 placed in this
comparison. Associate node115-coll-w12-5962b60 with the RPC paths in
the previous packet. This is an existing RE-002 dependency window.
No new byte credit or gate. The destination assignments use observed
native addresses. finish_grow remains 175 bytes versus 233 in the
target. Error handling and allocator implementations remain open.
Next compare the allocator-specific call paths against the existing
licensed allocation build. Base catalogue-check reported stale
research/catalogue/components.json during the preceding increment.
