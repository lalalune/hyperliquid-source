# RE-011 #3922 — RPC retention queues and their two growth bindings

Component evm-rpc, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0. Static observation and
compiled Rust comparison. No captured execution.

## Reproduce

Run from the repository root with Python 3, Capstone 5.0.7, pyelftools 0.33
and rustc 1.95.0 LLVM 22.1.2 on Linux x86-64.

    d=research/work-items/RE-010-node115-rpc-store-fifo/rpc-key-growth
    python3 -Bu "$d/replay.py" > work/growth.log
    diff -u "$d/offline.log" work/growth.log
    cargo test --offline --locked --manifest-path src/node115-rpc-store-fifo/Cargo.toml --target-dir work/i3922ring/test --release

## Evidence

Change types: non-ui

Proof of change: The parent packet stopped at growth. RE-002-node115-vecdeque-growth-link
identified two dependency windows by finite search. Here store.rs instantiates
the actual src/node115-rpc-store-fifo Store::insert with opaque transaction
and block payloads of 8 and 376 bytes. Each compiled update has one GOT
call to its object's deque grow function. The replay checks the parent
mutation FDEs and these original ELF VA paths via RELATIVE relocations.

| Store | Full queue call | Slot | Growth FDE, end exclusive | RawVec slot |
| --- | --- | --- | --- | --- |
| Transaction | 0x57e6bd3 | 0x64e5f48 | 0x57fed30..0x57fedc8 | 0x64e4fe8 |
| Block | 0x57e6f5d | 0x64ebce0 | 0x5800210..0x58002a8 | 0x64e5108 |

Both slots resolve to 0x5962b60..0x5962bc4. Its capacity calculation
selects max(4, 2 * old), with alignment 1 and stride 32 passed to
0x5963650. The growth bodies skip contiguous data. For wrapped data,
the high segment moves to the new end when its length is at most the
low segment's length or the extension cannot hold the low segment.
Otherwise the low segment moves past the old end. The tie updates head.

Runtime logs: offline.log retains the full bytes, Rust symbols, relocation
records and test results. The caller offsets 1729 and 1811 are displacement
offsets within the compiled update functions. The native slot assignments
are observations from #115, not blind predictions of linker order.

## Implementation and comparison

Test results: Both rustc --edition=2024 -O object builds repeated identically
per payload. Each matched 143/152 bytes before placement. Applying the
three GOTPCREL records with addend -4 at offsets 13, 109 and 148 gives
304/304 equal bytes over two complete FDEs, no masks. The last two slots
are GLOB_DAT memmove and memcpy. Swapping the first two aliases between
stores or changing the split tie to strict inequality breaks equality.
Two offline tests passed, covering replacement, the first eviction and
all eight head positions in a full eight-key deque. Wrapped growth is a
helper test since constant-limit stores need not reach it. Seven crate
release tests passed using the unchanged lockfile.

## Results and limitations

Associate existing dependency IDs node115-coll-w12-57fed30 and
node115-coll-w12-5800210 with these RPC callers. No additional byte
credit or gate. The Rust update bodies use BTreeMap and differ from the
native map. The emitted grow_one is 38 bytes versus 100 native bytes.
Next compare the full allocation path including finish_grow. No claim
for allocator internals, unwinding, payload destruction or whole ELF.
