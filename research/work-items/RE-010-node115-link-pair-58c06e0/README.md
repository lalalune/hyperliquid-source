RE-010 · Router-2 link pair handler 0x58c06e0 (232 B)
=====================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x58c06e0..0x58c07c8 (232 B) **matches** one
rustc 1.95.0 rebuild once its two call fields are placed: the GOTPCREL
call at native slot 0x64e7a80 (RELATIVE to 0x469fe90, FDE
0x469fe90..0x46a02ea) and the direct call at 0x5611a20 (FDE 0x5611a20..0x5611bc9). Neither callee
is compared. One new window (232 B) is registered.

Observations (target)
---------------------

* The second timed router 0x55faa80 calls it directly at 0x55fafe0 (the
  verifier checks that call). The call-free prefix occurs once in the
  image (`records.json`, `call_free_prefix_hits_in_image`).
* Payload byte +0x3d selects the path. Nonzero: a 40-byte stack value
  holds the third argument (20 bytes from `rdx`) at +0 and payload
  +0x28..+0x3c at +0x14, and the GOT callee gets exchange + 0x4c10 and a
  pointer to it. Zero: the same two 20-byte values in the other order go
  to 0x5611a20 together with the whole exchange.
* Both calls return `Result<(), ActionError>` (Ok niche 0x1a2). The paths
  share one error copy (0x70 bytes to result +0x10, byte 0xf) and one
  final store of the result byte (0xe on Ok).

Inferences
----------

* Result layout is the `Result<Success, ActionError>` model of
  RE-010-node115-signer-and-transfer-handlers.
* Source shape: `if a.flag { link(&mut ex.m, (user, a.addr))?; } else
  { unlink(ex, (a.addr, user))?; } Ok(Success::Unit)`, with the GOT
  callee in another crate (`ext.rs`, built as an rlib) and the direct
  callee in this crate. The two 20-byte values are modelled as a tuple
  of `User`; their real types, names and the byte at +0x3c are unknown.
* Binding the `if` result first (`let r = if .. ; match r ..`) gives a
  229-byte body (`verify.py --negative`, in `offline.log`).

Method
------

`verify.py` builds `ext.rs` as an rlib and `main.rs` against it twice with
`-Copt-level=3 -Coverflow-checks=yes --edition 2021 -Ccodegen-units=16
-Clto=thin`, requires one GOTPCREL relocation to `ext::link` and one call
relocation to `unlink`, finds the slot from the native `ff 15`
displacement, checks its RELATIVE target, places both fields and compares
all 232 bytes. Unplaced, 225 bytes agree. 1,856 single-bit flips fail.
`offline.log` records the commands and outputs.

Unknowns: callee bodies, names, unwind/CFI bytes, the router arm number and
whole-module identity. No gate change.
