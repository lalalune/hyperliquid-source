# RE-011 #3922 transaction FIFO release and exception edges

Component evm-rpc, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f5aa3da788308beb754f376f6f5371a654f6a6fb. Can an owned transaction
instantiation account for the destructor on both normal and exceptional
paths? Static observation and independent Rust candidate only.

## Reproduce

From root, fresh work/i3922/tx, rustc 1.95.0 (59807616e), LLVM 22.1.2,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Use the prior
rpc-key-finish lock and cached dependencies, including tikv-jemallocator
0.6.0. build.sh stages the existing FIFO library, the prior comparison
wrappers and owned.rs in the RE-002 finish-grow harness. ThinLTO,
opt-level 3, overflow checks and inline threshold 100. Only library tests
run. The post-LTO object is read statically.

    a=research/work-items/RE-010-node115-rpc-store-fifo/rpc-tx-release
    bash "$a/build.sh"
    python3 -B "$a/replay.py" > work/tx.log
    diff -u "$a/offline.log" work/tx.log
    sha256sum -c "$a/MANIFEST.sha256"

## Evidence

Change types: non-ui

Test results: Nine release tests passed including last owner, retained
external reference and zero limit. See tests.log (timing may vary).
Repeated build and comparison produced identical offline.log. The prior
finish and failure logs also replayed unchanged.

Proof of change: The prior usize instantiation had no owned payload.
The new wrapper has three GOTPCREL references to the same Arc drop_slow
symbol. Its complete 57-byte body matches ELF VA [0x5a8e7c0,0x5a8e7f9)
51 bytes raw and 57 placed. Both object GOTPCREL fields at +21 and +51
use slot 0x64df4a0 minus four minus field VA. RELATIVE points to
0x635de30 as in RE-002-node115-local23-tikv-jemalloc-sys-proof.
No masks. The payload capacity at +16 controls freeing pointer +24.
The implicit weak release at +8 can then free 40 bytes. Arc of a byte
vector fits these observations. Other types can share that layout.

Runtime logs: offline.log preserves raw caller and callee, object fields,
placed bytes, CIE, FDE and LSDA with every call classified. At 0x57e6ace
replacement uses 0x64e4cb8 directly. Both eviction loops load that slot
into rbp at 0x57e6aed and 0x57e6c2b. The slot resolves to the measured
body. The zPLR FDE at 0x137b1bc points to 0x3cfb84. Lookup 0x57e69f1
lands at 0x57e6cfd and the bounds failure at 0x57e6cf5 lands at
0x57e6d1d. Each decrements [r12] and on zero passes the saved incoming
handle at rsp+136 or rsp respectively to the same slot. Both resume at
0x57e6d30. Their destructor calls have separate action-1 pads calling
through 0x64df4c0. Growth 0x57e6bd3 and the other bounds failure
0x57e6cdc have zero pad. Changed LSDA destination, opcode and each
displacement failed equality.

## Results and limitations

Associate node115-w2-thinlto-5a8e7c0 with this RPC owner, no new registry
bytes or gate. Full caller differs (1227 compiled vs 910 native bytes).
Native map layout, exact payload type, allocator internals and runtime
unwinding remain open. Next resolve the two block cleanup destinations.
