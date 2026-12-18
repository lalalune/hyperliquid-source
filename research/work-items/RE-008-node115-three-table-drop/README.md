## RE-008 #3926: drop glue of a struct of three db_router tables, 5 copies of shape 90f0d04f83 (node 115)

Clean-room, MIT. No Hyperliquid binary is executed; the harness is project-authored Rust built
with rustc 1.95.0 (ThinLTO, opt-level 3, overflow checks) with the vendored tikv-jemallocator 0.6.0.

### Result

5 node 115 .eh_frame FDEs of 190 B each (**950 B**) are relocation-qualified matches of one
harness body (offline.log: PASS 5 windows, 750 non-relocation bytes equal, every relocation
destination decoded). These are new windows; none of the extents was registered before.

### What the bytes show (observation)

* Three 0x28-byte records at 0x0, 0x28 and 0x50, dropped in order. Each frees a byte buffer
  (capacity at +0, pointer at +8, alignment flag 0) and decrements an Arc at +0x18, calling the
  Arc release 0x1697b60 (already registered as the storage Arc database release) through a GOT slot.
* The landing pads drop the remaining records with the out-of-line drop_in_place of
  db_router::Table (0x2ac5080 and its twin 0x5a59450, already registered), then resume;
  a second unwind ends in panic_in_cleanup.

### Identity (inference, and its limits)

The record is db_router::Table (the name comes from the registered window of 0x3d545e0, layout
prefix buffer, store Arc, kind). The struct that holds three of them is not named in the binary;
Tables3 is a layout-equivalent representative. Callers are evm-rpc handlers (0x29eab90), node
runtime (0x2aeaef0, 0x2cb6500) and 0x2deeea0, 0x2e375a0, 0x5a8d150. The windows are registered as
storage / rust-core, like the Table drop itself, not as consensus first-party credit.

The GOT call to the Arc release needs Arc::drop_slow to be instantiated in an upstream crate
(harness/up), as in RE-008-node115-consensus-four-arc-drop-bytes; inside the probe crate it
becomes a direct call.

### Controls (negative results, in offline.log)

* two tables instead of three: 0/5 match.
* table without the prefix buffer: 0/5 match.

### Reproduce

    python3 -B research/work-items/RE-008-node115-three-table-drop/verify.py
    python3 -B research/work-items/RE-008-node115-three-table-drop/verify.py --build
    python3 -B research/work-items/RE-008-node115-three-table-drop/verify.py --controls
