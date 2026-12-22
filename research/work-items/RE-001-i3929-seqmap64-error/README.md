# RE-001 #3929 · IndexMap result cleanup at 0x3010df0

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static parsing only.

Why does the [state decoder](../RE-008-alt-state-type-decoders/)
cleanup at 0x1889520 fail to explain this complete 332-byte FDE?
At +61 the target advances the receiver by 16 and tail-calls
0x3025e80. The earlier build loads the word instead. Comparing its
target as a negative control leaves differences at +62 and +63.
The probe keeps the io::Error destructor address observable and uses
the state decoder's hashbrown 0.15.2 features, including allocator-api2.
Without the extra hashbrown features the trial yielded only 301 bytes.

The parent 0x32e4910 calls this routine at 0x32e50a4, 0x32e524e,
0x32e5260 and 0x32e527e. Seven signed entries at 0x657234 and seven
compiler table relocations agree on offsets 61, 61, 273, 273, 273,
243 and 243. The successful path walks 64-byte buckets, scales inner
capacity by eight and releases the outer buffer at 64 bytes per
bucket. Overflow sites reference raw/mod.rs lines 2489 and 169.
The unwind path drops the vector at 0x30055a0 before resuming.

Run `python3 research/work-items/RE-001-i3929-seqmap64-error/verify.py`
from the root with the indexed target. The locked offline Rust 1.95.0
probe uses ThinLTO and 16 codegen units with a no-op linker. It adapts
the [slab probe](../RE-001-i3929-slab-row272/) and retains the compiler
body before placement. Symbol labels discard v0 crate disambiguators,
LLVM suffixes and anonymous object hashes. No instruction is rewritten.

293/332 raw bytes and all 292 fixed bytes agree. Check the ten four-byte
operands separately, including three references through 0x64df4a0.
Each of 332 single-bit mutations must change a fixed byte or a destination.
The key and value types are layout witnesses. This does not identify
the original map or establish equivalence of its callees. A next check
would trace the parent's two stack slots back to their producers.
