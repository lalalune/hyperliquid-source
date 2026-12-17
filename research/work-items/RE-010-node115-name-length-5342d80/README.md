RE-010 · Router-2 name length handler 0x5342d80 (173 B)
=======================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x5342d80..0x5342e2d (173 B) **matches** one
rustc 1.95.0 rebuild once its single GOTPCREL call field is placed at the
native GOT slot 0x64e6a38, whose RELATIVE entry names 0x3c193d0 (FDE
0x3c193d0..0x3c1a24b, not compared). One new window (173 B) is
registered.

Observations (target)
---------------------

* The second timed router 0x55faa80 calls it directly at 0x55fb1ad (the
  verifier checks that call). The 66-byte call-free prefix occurs once in
  the image (`records.json`, `call_free_prefix_hits_in_image`).
* The payload is a string (`ptr` at +8, `len` at +0x10). Length 101 or
  more: result word 0x158 at +0x10 and the payload address at +0x18,
  result byte 0xf. Otherwise an indirect call through the GOT gets the
  exchange + 0x1348, the unchanged third argument, the string pointer and
  length, zero in r9 and a zero dword on the stack. A 0x1a2 word from the
  callee gives result byte 0xe; otherwise its 0x70-byte error is copied to
  result +0x10 under byte 0xf.

Inferences
----------

* Result layout is the `Result<Success, ActionError>` model of
  RE-010-node115-signer-and-transfer-handlers (`Success::Unit` = 14,
  `ActionError::TooLong(&String)` = 0x158, Ok niche 0x1a2).
* The callee lives in another crate (a GOT call under thin LTO, modelled
  by `ext.rs` built as an rlib). Its two trailing zero arguments are
  modelled as `0u64, 0u32`; their real types and names are unknown.
* The length check is written `len().min(101) == 101`, as in
  RE-010-node115-signer-and-transfer-handlers; the plain `len() > 100`
  gives `cmp r8, 0x64` / `jbe`: 2 placed bytes differ
  (`verify.py --negative`, in `offline.log`).

Method
------

`verify.py` builds `ext.rs` as an rlib and `main.rs` against it twice with
`-Copt-level=3 -Coverflow-checks=yes --edition 2021 -Ccodegen-units=16
-Clto=thin`, requires one GOTPCREL relocation to `ext::set_name`, reads
the native call `ff 15` displacement to find the slot, checks the slot
RELATIVE target, writes S+A-P for the slot and compares all 173 bytes.
Unplaced, 169 bytes agree. 1,384 single-bit flips fail. `offline.log`
records the commands and outputs.

Unknowns: callee body, names, unwind/CFI bytes, the router arm number and
whole-module identity. No gate change.
