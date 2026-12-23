RE-001 #115: drop glue of Mutex<Option<BufWriter<File>>> (0x1569a60)
=====================================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**1 new window, 150 bytes (0x1569a60..0x1569af6). The compiled
`core::ptr::drop_in_place::<std::sync::Mutex<Option<std::io::BufWriter<std::fs::File>>>>` has the FDE length, and
every byte outside the 7 relocation fields is equal (122 of 150).** Two builds with 1 codegen unit give the same body
(offline.log). The matcher names the callees: `<BufWriter<File>>::flush_buf` (0x1533e80, already registered by the
liner packet; the body this harness emits for it differs, so that callee is not claimed here), `drop_in_place::<Error>`
(0x1538380, already registered; the harness body is equal), `_rjem_sdallocx` and `_Unwind_Resume`; `close` goes
through the libc slot.

This is generic std/core drop glue of std types only, so it is registered with `dependency: rust-core`, not as
first-party foundation credit.

Observations
------------

- Layout read from the #115 body: Option niche on the Vec capacity at +8 (`neg`/`jno` on i64::MIN), BufWriter
  `panicked` flag at +0x20, buffer pointer at +0x10, fd at +0x24. A std Mutex (u32 futex, poison byte) occupies
  +0..+8, which places the data at +8.
- BufWriter's Drop is inlined: flush_buf unless panicked, the io::Error result kept in a stack slot and dropped through
  its address, then the buffer is freed and the fd closed (also on the unwind path).
- Callers: 0x156aecf (drop glue of a larger value that holds this mutex at +0x38 and a String at +0) and the landing
  pad at 0x157097d (the mutex in a stack slot at rsp+0x1c0). The owning type is not named here.

Build device (not a claim about the node)
-----------------------------------------

`keep` owns the value so the glue is a function of its own; `put` gives flush_buf a second caller so it stays out of
line; `roots` takes the addresses of BufWriter::flush and of the io::Error glue (as in the liner packet), so the error
is dropped through its address. All three are never-inlined so ThinLTO does not import them into the binary crate.

Negative results
----------------

- 16 codegen units: 127 bytes, BufWriter's Drop is not inlined in the same way and the io::Error is passed by value;
  92 bytes differ outside relocations (offline.log).
- During exploration (not retained as builds): `struct { u64, Option<BufWriter<File>> }` puts the writer at +0;
  without `put` the single-unit build inlines flush_buf (0x1fe-byte glue).

Reproduce
---------

    research/work-items/RE-001-node115-foundation-bufwriter-mutex-drop/build.sh BUILD/m1a 1
    research/work-items/RE-001-node115-foundation-bufwriter-mutex-drop/build.sh BUILD/m1b 1
    research/work-items/RE-001-node115-foundation-bufwriter-mutex-drop/build.sh BUILD/m16 16
    python3 research/work-items/RE-001-node115-foundation-bufwriter-mutex-drop/replay.py BUILD/m1a BUILD/m1b
    python3 research/work-items/RE-001-node115-foundation-bufwriter-mutex-drop/replay.py --control BUILD/m16
    python3 research/work-items/RE-001-node115-foundation-bufwriter-mutex-drop/replay.py
    python3 research/work-items/RE-001-node115-foundation-bufwriter-mutex-drop/register.py

tests/test_foundation_bufwriter_mutex_drop_115.py rechecks the retained body against #115 without a build.
