# RE-011 #3922 — RPC store growth through the allocator dispatch

Component evm-rpc, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cac6eb0202636fd8758eaed6fffcd1a8c6dbe88d. Static Rust comparison.
Does one build of the two reconstructed store updates reproduce all four
complete growth FDEs including the previously short finish_grow?

## Reproduce

From root on Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2,
Python 3, Capstone 5.0.7, pyelftools 0.33. Use a fresh work/i3922/build
and cached Cargo.lock dependencies. Only reconstructed tests execute.
The comparison reads post-ThinLTO objects without running the linked bin.

    p=research/work-items/RE-010-node115-rpc-store-fifo/rpc-key-finish
    bash "$p/build.sh"
    python3 -Bu "$p/replay.py" > work/finish.log
    diff -u "$p/offline.log" work/finish.log
    sha256sum -c "$p/MANIFEST.sha256"
    cargo test --offline --locked --release --manifest-path src/node115-rpc-store-fifo/Cargo.toml --target-dir work/i3922/test

Allow elapsed test time to vary. The script stages the existing FIFO
lib.rs and flat.rs with the adjacent rpc-key-allocation/multi.rs wrappers
in the library crate of the RE-002-node115-alloc-finish-grow64 harness.
Its three Cargo manifests are reused with an offline lock resolution,
tikv-jemallocator 0.6.0 and tikv-jemalloc-sys 0.6.1. Release opt-level 3,
overflow checks, thin LTO, save-temps and LLVM inline threshold 100.
The flags and extra layout instantiations are experimental inputs.

## Evidence

Change types: non-ui

Proof of change: The previous replay still yields a 175-byte finish_grow.
In exploratory ThinLTO builds the two store and row wrappers alone gave
177 bytes. Adding the align-32 control gave 222 bytes and still specialized
the key grow_one to 168 bytes. Retaining the three-byte deque too yields
233 and 100 respectively. These extra layouts exercise generic codegen.
Neither is a claim about native RPC data.

Runtime logs: offline.log contains raw object bytes, relocation records,
placed bytes and native bytes from decoded .eh_frame ranges. Both compiled
store wrappers call the same deque growth symbol through GOTPCREL fields
at +549 and +579. The native call sites at ELF VAs 0x57e6bd3 and
0x57e6f5d use distinct aliases as checked by the nested prior replay.

## Implementation and comparison

| Native ELF VA range, end exclusive | Raw equal | Placed equal |
| --- | ---: | ---: |
| 0x57fed30..0x57fedc8 | 143 | 152 |
| 0x5800210..0x58002a8 | 143 | 152 |
| 0x5962b60..0x5962bc4 | 95 | 100 |
| 0x5963650..0x5963739 | 221 | 233 |

The grow_one PLT32 field at +54 names the local finish_grow section.
Its four GOTPCREL fields at +111, +125, +168, +179 bind rallocx,
realloc, mallocx and malloc respectively. The prior replay verifies
the corresponding RELATIVE destinations. Alignment 1 and width 32
select malloc for initial positive capacity and realloc for expansion
after layout checks. The aligned variants remain in the full comparison.
All fields use S - 4 - P with observed destination or slot VAs. No masks.

Test results: Two rebuilt library and bin comparisons gave identical logs,
602/637 raw and 637/637 placed. All twelve individual displacement
perturbations failed equality. The first verifier incorrectly required a
call for memcpy. Disassembly shows a tail jump ff 25 at +146, now checked
separately. Two harness tests and seven release tests passed. Base
catalogue-check reported stale research/catalogue/components.json.

## Results and limitations

Associate existing rust-alloc node115-coll-w12-5963650 with the two RPC
paths in rpc-key-allocation. No new registry bytes or gate. Caller bodies,
map implementation, linkage order and allocator internals remain outside
the match. Next check the failure transfer and its two outgoing bindings
in the same build.
