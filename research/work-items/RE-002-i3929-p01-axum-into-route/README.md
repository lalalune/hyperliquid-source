RE-002 / issue 3929 lane, info-api-p01 part list · node 115 · axum 0.8.4 into_route closure (0x2dd6b50)
==========================================================================================================

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: the captured binary is read and never executed. offline.log holds the raw commands and outputs.
Worker: info-api-p01 (the function was on part list info-api-p01 by address proximity; it is axum code).

Result (partial: relocation-qualified, two references differ)
---------------------------------------------------------------

One complete .text FDE, 0x2dd6b50..0x2dd6bcf (127 B, 104 raw-equal), compares relocation-qualified with a body that
rustc 1.95.0 compiles from axum 0.8.4 source (axum::boxed::BoxedIntoRoute::from_handler, its into_route closure
"|handler, state| Route::new(Handler::with_state(handler, state))", emitted as core::ops::function::FnOnce::call_once).

| offset | field | outcome |
|---:|---|---|
| 40 | GOT call _rjem_malloc | equal |
| 74 | lea route vtable (0x64513f8 in node 115) | differs: its drop slot is the handler service drop glue of our stand-in type |
| 96 | GOT call handle_alloc_error | equal |
| 109 | call drop_in_place of the handler (0x2df3380, 84 B in node 115) | differs: ours is 192 B (inner drop inlined) |
| 117 | PLT _Unwind_Resume | equal |
| 123 | GOT call panic_in_cleanup | equal |

The window is registered with dependency vendored-crates (axum) under component foundation, as the existing
axum MakeErasedHandler windows are. It is not first-party info-api credit.

Observations (binary)
---------------------

- 0x2dd6b50 copies a 40-byte value to the stack, allocates 0x28 bytes, moves the value into the box and returns
  (box, 0x64513f8). Its cleanup pad calls 0x2df3380, which drops a 32-byte value at +8 (call 0x2ded680: three Arc
  fields at +0, +8, +16) and then an Arc at +0.
- Its address is stored at 0x2cf9f28 in 0x2cf9e80, which builds a MethodRouter (nine empty method endpoints at
  stride 0x18, a fallback with the ZST vtable 0x6451398, allow_header None), boxes a 48-byte (fn, handler)
  pair with vtable 0x64504b8 (MakeErasedHandler) and calls 0x2d4adf0; its cleanup drops a MethodRouter
  (0x2dfdda0, registered as drop_in_place of axum::routing::method_routing::MethodRouter). Nine endpoints is the
  axum 0.8 MethodRouter (0.6 has eight), consistent with axum 0.8.4 in the crate-version join.
- 0x2cf9e80 is reached from 0x2aede0d and 0x2cb939b (node start-up). Which node server and handler this is was
  not established.

Inference
---------

- The handler is a closure with a 32-byte capture followed by an Arc capture (drop order +8 then +0). Its real
  capture types are not recovered; main.rs uses stand-ins of the same size. The into_route body depends only on the
  handler size and on it having drop glue, which is why everything outside the two reference fields is equal.
- Negative control: the same route with a 32-byte handler (main.rs control) compiles to 110 B and does not
  qualify at 0x2dd6b50. That control body does compare relocation-qualified (87 raw-equal) with the 110-byte FDE
  0x2dd6ae0, already registered by RE-011-i3922-router-captures as an evm-rpc "RPC service constructor" from a
  modeled source. This build suggests 0x2dd6ae0 is the same axum into_route closure for a 32-byte handler; that
  window is left unchanged here (other lane), and the observation is recorded for its owner.

Method
------

1. build.sh builds main.rs with cargo 1.95.0 (Cargo.lock pins axum 0.8.4, axum-core 0.5.6, tikv-jemallocator 0.6.0;
   ThinLTO, overflow checks, default 16 codegen units, CARGO_INCREMENTAL=0, -C save-temps).
2. pack.py runs the rust-core lane matcher (RE-002-i3929-rust-core-drop-layouts/tools/relmatch.py) over the objects,
   requires the window to be unregistered and relocation-qualified, records every relocation outcome, the negative
   control and its comparison at 0x2dd6ae0, and writes bodies.bin, windows.json, the shard
   research/byte-windows/vendored-crates-p01-axum-into-route.json and the evidence pins.
3. tests/test_node115_p01_axum_into_route.py rechecks pins, the complete FDE, both body hashes, raw-equal count,
   that exactly fields 74 and 109 differ, the overlap rule, a one-bit flip at every non-relocation byte, and the control.

Limits
------

- Tried without success to get the handler drop glue to 84 B: three Arc fields of u64, u32 and u16 (72 B), and of
  String, Vec of u8 and Vec of u64 with six extra drop users, at codegen-units 1, 4, 16, 64 and 256 (192 B each:
  the 32-byte inner drop is always inlined; in node 115 it stays out of line as 0x2ded680). Exploratory, not committed.

Reproduce (repository root)
---------------------------

    p=research/work-items/RE-002-i3929-p01-axum-into-route
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" work/p01-axroute
    python3 "$p/pack.py" work/p01-axroute/release/deps
    python3 tools/run_tests.py --only tests/test_node115_p01_axum_into_route.py
