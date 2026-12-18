# RE-009 · Remaining rows after filtered map construction

ABCI / rust-alloc, #3923. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [filtered map trace](../RE-009-abci-filtered-map/README.md)
records two constructor calls in 0x50feba0. Adapting its 20-byte key,
112-byte value and 144-byte detail layout to consuming iterators
connects three cleanup paths in this same caller.

| Destination | First direct call | Second direct call |
|---|---|---|
| Constructor 0x4da8f20 | 0x50fecd5 | 0x50fed9e |
| Ring 0x585ba80 | 0x50fedf6 | 0x50ff8e2 |
| Tree 0x5255d70 | 0x50fee38 | 0x50ff92b |

On unwind, 0x50ffaaf passes RSP+232 to 0x50eefb0 between calls to
0x50f22a0 and 0x50eebd0. Tag 2 selects the ring at +8. Its protected
call has a pad at +77 that releases the 136-byte rows. Other valid
states select the tree. The tree loop calls 0x51db5b0, also called
directly at 0x50ff1fd. It indexes 112-byte values and advances 144
bytes per detail, freeing the buffer at +32 before the outer storage.

The [registered ring](../RE-009-abci-filtered-storage/README.md)
matches again. The local tree step is 958 bytes against 938. Neither
adds credit. The neighboring stack destructors remain outside scope.
Only the 119-byte dispatch and 175-byte tree loop count, with 264/294
raw and 262/262 outside eight resolved compiler fields.

Replay from the root with Rust 1.95.0 for x86_64-unknown-linux-gnu,
Capstone 5.0.7 and the pinned FDE index

    python3 research/work-items/RE-009-i3923-filtered-iter-drop/verify.py
    python3 -m unittest discover -s tests -p test_filtered_iter_drop_115.py

Replay checks eleven direct calls and flips every byte to require a
changed destination or failed comparison. No captured code executes.
