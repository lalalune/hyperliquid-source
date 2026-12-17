RE-010 · Router-2 name stamp handler 0x532ebc0 (181 B)
======================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x532ebc0..0x532ec75 (181 B) **matches** one
rustc 1.95.0 rebuild once its single GOTPCREL call field is placed at the
native GOT slot 0x64e50b0, whose RELATIVE entry names 0x3c17590 (FDE
0x3c17590..0x3c17fb9, not compared). One new window (181 B) is registered.

Observations (target)
---------------------

* The second timed router 0x55faa80 calls it directly at 0x55fb771 (the
  verifier checks that call). The call-free prefix occurs once in the
  image (`records.json`, `call_free_prefix_hits_in_image`).
* It is the sibling of RE-010-node115-name-length-5342d80: same string
  length guard (101 or more gives error word 0x158 with the payload
  address), same Ok niche 0x1a2 and error copy. Differences: before the
  guard it copies 12 bytes from exchange +0x60 (dword +0x68 first, then
  qword +0x60) to the stack, and the GOT callee gets a pointer to that
  copy in r9 instead of two zero arguments.

Inferences
----------

* The copied value is a 12-byte type with 4-byte alignment, taken by
  reference by a callee in another crate (`ext.rs`, built as an rlib):
  `let at = ex.at;` before the guard, then `set_name_ref(.., &at)`.
  `[u32; 3]`, three `u32` fields, `[u8; 8]` + `u32` and `[u8; 12]` all
  gave the same instructions in scratch probes (not replayed here); `main.rs` uses `[u32; 3]`. A
  16-byte `{u64, u32}` type copies the fields in the other order:
  14 placed bytes differ (`verify.py --negative`, in `offline.log`).
* The meaning of the value, field names and the callee are unknown.

Method
------

As in the name-length packet: `verify.py` builds `ext.rs` as an rlib and
`main.rs` against it twice with `-Copt-level=3 -Coverflow-checks=yes
--edition 2021 -Ccodegen-units=16 -Clto=thin`, requires one GOTPCREL
relocation to `ext::set_name_ref`, finds the slot from the native
`ff 15` displacement, checks its RELATIVE target, places S+A-P and
compares all 181 bytes. Unplaced, 177 bytes agree. 1,448 single-bit flips
fail. `offline.log` records the commands and outputs.

Unknowns: callee body, names, unwind/CFI bytes, the router arm number and
whole-module identity. No gate change.
