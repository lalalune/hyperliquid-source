RE-001-i3919-vec-clone-t336
===========================

Status: node 115 FDE 0x5b48d60 (298 B) is relocation-qualified against a rebuild of the Rust 1.95.0
sysroot generic <Vec<T> as Clone>::clone for a 0x150-byte, 16-aligned element with an out-of-line
Clone (266 / 266 bytes equal outside 8 relocation operands; two clean builds agree). One new window,
dependency rust-alloc, component foundation. No first-party credit. Found while working the exchange
part list (3919); it does not close any gate.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Window |
| --- | ---: | ---: | ---: | --- |
| 0x5b48d60 | 298 | 266 / 266 | 8 | node115-vec-clone-t336-5b48d60 (new) |

- Relocation operands: handle_error GOT 0x64df498 (twice), malloc GOT 0x64df480, the element clone
  0x5acd160 (unregistered), memcpy GOT 0x64df508, the unwind guard drop_in_place::<Vec<T>> 0x5b145b0
  (registered window node115-vecdrop-variant-5b145b0, element size 0x150), _Unwind_Resume 0x63f0a50
  and panic_in_cleanup GOT 0x64df4c0.
- Direct call sites: 0x567adae in unregistered FDE 0x567a810 and 0x5ba7450 in unregistered FDE 0x5ba73c0.

Inferences
----------

- T is 0x150 bytes, 16-aligned (handle_error and the empty dangling pointer use 0x10) and clones out of
  line through 0x5acd160. The probe uses [u128; 21] with inline(never) Clone and Drop as a stand-in.
- The owner of T is not established: 0x567a810 is reached from large unregistered functions near
  exchange and staking code. The window is therefore tagged foundation / rust-alloc, not exchange.

Unknowns
--------

- The real element type and the owner of its callers.

Reproduce
---------

    python3 research/work-items/RE-001-i3919-vec-clone-t336/verify.py
