RE-010 #3924: node-runtime drop glue 0x51c16d0 (eight out-of-line field drops)
==============================================================================

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete .eh_frame FDE 0x51c16d0..0x51c17c0 (240 B) equals a rustc 1.95.0 rebuild in every byte outside
  its relocation fields: 179/240 raw-equal, 0 non-relocation diffs, 17 relocation fields bound to 10 node addresses
  (see offline.log). Registered with component node-runtime (owner table: its 1 caller, 0x51d0d23, is first-party
  node-runtime code) and dependency rust-core, because the body is compiler-generated drop glue.
- Static ELF reads and an offline build only; the node was not executed.

Observations
------------

- The function drops eight consecutive 0xc8-byte fields at +0x0, +0xc8, ..., +0x578 by calling eight distinct
  out-of-line drops (0x51c8640, 0x51b5da0, 0x51af470, 0x51af0f0, 0x51af330, 0x51c8400, 0x51af230, 0x51b1ab0, every
  one an FDE start); the last is a tail jump. Landing pads drop the remaining fields and end in _Unwind_Resume
  (0x63f0a50) through GOT slot 0x64df4c0.

Rebuild
-------

harness/src/lib.rs: struct Logs of eight fields F0..F7, each [u64; 25] (0xc8 B) with an inline(never) Drop that
calls an external sink, so every field drop can unwind and stays out of line, and the distinct field numbers keep the
eight bodies from being merged. cdylib, thin LTO, overflow checks, tikv-jemallocator 0.6.0 (vendored paths from main).

Inference and unknowns
----------------------

- Layout representative: F0..F7 reproduce the field size, order and unwinding out-of-line drops only. The node field
  types (other node-runtime packets model them as optional log buffers) are not rebuilt here, and the eight callee
  drops are not part of this window.

Commands
--------

- python3 research/work-items/RE-010-i3924-log-fields-drop/verify.py (replay against the node)
- python3 research/work-items/RE-010-i3924-log-fields-drop/verify.py --build (fresh offline rebuild equals rebuilt.hex)
- python3 tools/run_tests.py --only tests/test_action_dispatch_i3924_log_fields_drop_115.py

offline.log holds the output of verify.py --write.
