# Which allocation does the final count protect?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The relative relocation at 0x64e7410 identifies 0x5a8f070.
After 0x565c0c0 receives the payload at +16, the optional
handle at +32 is released before the dynamic pair at +16/+24.
The latter uses a table-derived allocation size. On unwind
from the initial call the pair goes to 0x5a3eac0 instead.

Both exits test the outer pointer against -1 and decrement
the count at +8 before freeing a fixed 40 bytes on last use.
The model treats that count as weak and assumes a live,
exclusively owned payload on entry. The relocation alone
does not establish a caller. Look for reads of the slot
to test the entry assumptions and identify the callback.

Run python3 research/work-items/RE-001-i3929-weak-after-dynamic/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 100.
[Records](records.json) show 274/306 raw, 266/266 fixed, 10 placements
and 306 mutations. No captured code runs.

The window at 0x5a8f070 belongs to
[the Arc drop_slow packet](../RE-001-node115-alloc-arc-drop-slow-payloads/),
which reads the function as Arc::drop_slow with a 40 byte
allocation and finds nine call sites through 0x64e7410. The check
requires that window to have the same extent and target digest,
and registers nothing itself.
