RE-002 · node #115 async fn future drops rebuilt with real async functions
=========================================================================

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is never executed.

What this packet shows
----------------------

10 complete `.text` FDEs (665 bytes, all on the `rust-core-p04` part list) equal the compiled
`core::ptr::drop_in_place` of five `async fn` futures in [probe/main.rs](probe/main.rs) outside
27 relocation fields; 572 bytes are raw-equal. Each future drops its parameters when unresumed, and its
awaited future when suspended, with the drop flags the compiler adds for parameters moved into that future.

- 0x2a9fb70 and 0x2c8cd80: one owned parameter moved into the awaited future.
- 0x2aabe00 and 0x2aac7d0: a `u8` parameter before the owned one; this adds the drop flag at +0x1ed1.
- 0x29ea4e0: 48 bytes of Copy parameters and a `u8` before the owned one.
- 0x2ac34f0, 0x2ca6d30 and 0x5a57d10: a `String` local kept across the await.
- 0x2aaab40 and 0x2c93260: a `String` parameter moved into a task and an unused 40-byte Copy parameter;
  the awaited value is a join handle whose drop tries a compare-exchange of the task state from 0xcc to
  0x84 and otherwise calls the fifth vtable entry, as tokio `JoinHandle` does. The handle is a stand-in
  written from the bytes; tokio itself is not built here.

Parameter and awaitee types are stand-ins whose `Drop` calls a function named `n115_<address>`, as in
RE-002-node115-rust-core-drop-glue. Their sizes come from the offsets in the node code. The function names,
parameter names and what the futures do are not known.

Outcomes per relocation field: 14 equal (allocator and unwind imports) and 13 stand-in. For each
stand-in the record says whether the destination is the named address or another function; copies call
other functions of the same shape.

Near misses, not registered
---------------------------

0x2ac08b0, 0x2ac2bf0 and 0x2aab8c0 compile to bodies that differ only in the offsets of the state byte
or drop flags (for example 0x20 instead of 0x23); the probe functions y2ac08b0, y2ac2bf0 and y2aab8c0
are kept for that reason.

Reproduce
---------

    bash build.sh OUT
    python3 -B tools/packet.py . --rebuild --objects OUT/objects
    python3 -B tools/packet.py . --check

`build.sh` uses rustc 1.95.0 with ThinLTO, opt-level 3 and overflow checks, for 1 and 16 codegen units.
`offline.log` is the raw output of these commands. The tools are those of RE-002-node115-rust-core-drop-glue.
