RE-010 · Router-2 user class gate handler 0x52562e0 (248 B)
===========================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x52562e0..0x52563d8 (248 B) **matches** one
rustc 1.95.0 rebuild once its seven relocation fields are placed:

| Field | Native destination | Checked |
| --- | --- | --- |
| direct call user lookup | 0x4ef4480 | not compared |
| GOT load of the `LazyLock` static | slot 0x64e71a8, RELATIVE to 0x64fd9b0 | not compared |
| `lea` of the `call_once_force` closure vtable | 0x64aa698 | drop, size, align words equal; two method pointers (0x561fc40, 0x5613900) |
| `lea` of the panic `Location` | 0x64aa6c0 | `library/std/src/sync/once.rs` line 219, column 20 |
| GOT call `Once::call` (futex) | slot 0x64df9f0, RELATIVE to 0x5c87d50 | not compared |
| direct call payload conversion | 0x5201f30 | not compared |
| direct call continuation | 0x55aca20 | not compared |

One new window (248 B) is registered; no callee or data earns credit.

Observations (target)
---------------------

* The second timed router 0x55faa80 calls it directly at 0x55fba68 (the
  verifier checks that call). The 56-byte call-free prefix occurs once in
  the image (`records.json`, `call_free_prefix_hits_in_image`).
* The third argument (20 bytes) is copied to the stack and looked up in
  exchange + 0x14d8. Then the `Once` state of an external static is read
  (+0x40; nonzero runs `Once::call` with the closure vtable and
  `Location` above). A miss uses the static. Byte +0x3c of the result:
  4 needs exchange byte +0x7b8; otherwise exchange byte +0x7b9 or a value
  below 3 passes. A failure writes error word 0x185 and result byte 0xf.
  On pass, 0x5201f30 converts the payload into a stack value, and
  0x55aca20 writes the result from (exchange, third argument, value).

Inferences
----------

* Source shape (`main.rs`): `let info = ex.user_info(&{ user }).unwrap_or(&*DEFAULT);`
  with `DEFAULT: LazyLock<Info>` in another crate (`ext.rs`) and
  `user_info` an inlined `Exchange` method over a `HashMap` lookup that is
  not inlined; then `if info.class == Class::C4 { ex.allow4 } else
  { ex.allow_hi || info.class < Class::C3 }`, error `ActionError::Class`
  (0x185, as modelled in RE-010-node115-signer-and-transfer-handlers), and
  `finish(ex, user, Built::from_args(a))`.
* The class is a five-variant enum with `PartialOrd`; with a plain `u8`
  the two flag/class tests come out in the other order (scratch, not
  replayed). Calling `ex.users.get(&{ user })` directly instead of the
  inlined accessor moves one `lea` ahead of the key copy: 22 placed bytes
  differ (`verify.py --negative`, in `offline.log`).
* All names, the map and static types and the meaning of the two flags
  are unknown.

Method
------

`verify.py` builds `ext.rs` as an rlib and `main.rs` against it twice with
`-Copt-level=3 -Coverflow-checks=yes --edition 2021 -Ccodegen-units=16
-Clto=thin`, identifies the seven relocations by symbol, kind and
opcode, reads both GOT slots from the native displacements and requires
RELATIVE entries for them, checks the native and rebuilt vtable and
`Location` data as above, places all fields and compares all 248 bytes.
Unplaced, 221 bytes agree. 1,984 single-bit flips fail. `offline.log`
records the commands and outputs.

Unknowns: callee bodies, the static and its initialiser, names,
unwind/CFI bytes, the router arm number and whole-module identity. No
gate change.
