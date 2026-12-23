RE-001 #115: drop glue of the base process entry, two copies (0x1569d40, 0x1538160)
====================================================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**2 new windows, 786 bytes (0x1569d40..0x1569ec9 and 0x1538160..0x15382e9, 393 bytes each). The compiled
`drop_in_place::<Entry>` has the FDE length of both, and every byte outside the 13 relocation fields is equal (341 of
393 in each).** Builds with 16 and 1 codegen units give the same body (offline.log). The repository matcher names the
callees: `drop_in_place::<Option<Child>>` (0x156add0 for the first copy, 0x1539500 for the second; both have the body
of the compiled function), `_rjem_sdallocx` and `_Unwind_Resume`; the four `close` calls go through the libc slot.

The type (`harness/b/src/lib.rs`): the dropped fields, their offsets and their drop order are what #115 shows; the
field names and the fields that need no drop are stand-ins chosen so that rustc 1.95 gives the same 0xb0-byte layout.

    pub struct Entry {
        pub name: String,               // +0x00, dropped 1st
        pub args: Vec<String>,          // +0x18, 2nd
        pub hook: Box<dyn Fn() + Send>, // +0x58, 3rd
        pub child: Option<Child>,       // +0x80, 4th (None = tag 2; stdin/stdout/stderr/pidfd closed unless -1)
        pub log: String,                // +0x30, 5th
        pub delay: Duration, pub x: u64, pub y: u64, pub restarts: u64,   // +0x48 .. +0x80, no drop
        pub a: u32, pub b: u32, pub c: u32, pub mode: u8, pub kind: u8,   // after the child, no drop
    }

Observations
------------

- The two bodies are equal outside relocations; only the out-of-line `Option<Child>` drop of the cleanup path differs
  (one instance per codegen unit). 0x1569d40 is called from the landing pad of the run-client thread body 0x155f8d0;
  0x1538160 from two landing pads in the dispatch loop 0x1565f40 (0x15677a0, 0x15677e0). Both are direct calls, so
  the type and the callers are in one crate (base). The owner table lists 0x1538160 as `component:foundation` and
  0x1569d40 as unknown; both are registered under foundation.
- The cleanup path (the hook destructor unwinds) frees the box, calls the `Option<Child>` drop out of line and frees
  the String at +0x30: the drop order is name, args, hook, child, log.

Build device (not a claim about the node)
-----------------------------------------

`keep` and `keep2` are never-inlined owners that make the drop glue a function of its own.

Negative result
---------------

- `--features base/order` declares the hook after the child, so it is dropped after it: 398 bytes, 180 differ
  outside relocations (offline.log).

Reproduce
---------

    research/work-items/RE-001-node115-foundation-entry-drop/build.sh BUILD/ed16 16
    research/work-items/RE-001-node115-foundation-entry-drop/build.sh BUILD/ed1 1
    research/work-items/RE-001-node115-foundation-entry-drop/build.sh BUILD/edc 16 --features base/order
    python3 research/work-items/RE-001-node115-foundation-entry-drop/replay.py BUILD/ed16 BUILD/ed1
    python3 research/work-items/RE-001-node115-foundation-entry-drop/replay.py --control BUILD/edc
    python3 research/work-items/RE-001-node115-foundation-entry-drop/replay.py
    python3 research/work-items/RE-001-node115-foundation-entry-drop/register.py

tests/test_foundation_entry_drop_115.py rechecks the retained body against #115 without a build.
