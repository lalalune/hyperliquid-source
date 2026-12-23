# RE-001 #3917: one-element Vec of the shared Error (0x420cba0)

Bridge worker packet for issue #3917. The function is reached from `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

`probe/errs/src/lib.rs` (MIT):

```rust
#[inline(never)]
pub fn one(e: Error) -> Vec<Error> {
    vec![e]
}
```

The probe is built with rustc 1.95.0, opt-level 3, overflow checks, 16 codegen units, thin LTO and the jemalloc stub in
`probe/support`. `one` is called from the `app` program in another crate. It compiles to 153 bytes. These match the
complete #115 FDE 0x420cba0 outside five operands, relocation-qualified: 133 bytes are equal outside the operands, and
`verify.py` rejects all 153 single-byte flips and the removal of each operand. It is not raw-equal.

| Operand | #115 destination |
| --- | --- |
| GOT `_rjem_malloc` | slot 0x64df480 -> 0x6355830 |
| GOT `handle_alloc_error` | slot 0x64df490 -> 0x141e251 |
| call `drop_in_place::<Error>` (unwind path) | 0x42320d0, registered as the drop of the shared error type |
| call `_Unwind_Resume` | 0x63f0a50 |
| GOT `panic_in_cleanup` | slot 0x64df4c0 -> 0x1680cab |

## What the bytes show, and what they don't

* Observed: the function allocates 0x70 bytes, moves the 16-byte-aligned argument into the allocation and returns
  `Vec { cap: 1, ptr, len: 1 }`. If the allocation fails, the unwind path drops the argument with 0x42320d0.
* Observed: there are no direct calls to it. `.rela.dyn` holds a slot 0x64e7b10 -> 0x420cba0, and the action-dispatch
  function 0x2c28f20 calls through that slot twice (0x2c29932, 0x2c29d89), each time with an error of variant tag
  0x6e that it has just built (`offline.log`).
* Inferred: the helper is not inlined, and the call goes through the GOT, so it lives in another crate than its caller.
  `#[inline(never)]` reproduces the bytes; the real attribute may be `#[cold]` or a size decision.
* Unknown: the name of the function and of its crate, and the error type itself. `Error` in the probe is a stand-in
  with the same size (0x70), alignment (16) and non-trivial drop. These are the only properties these bytes depend on.
  The window is attributed to its caller's component, `action-dispatch`.

## Check

`python3 verify.py` compares the committed body (`bodies.bin`) and operands (`records.json`) with #115. `--build`
compiles the probe twice and requires the committed output. `offline.log` holds the commands and their output.
