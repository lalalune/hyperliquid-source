RE-010 · Router-2 user flag handler 0x532fc60 (104 B)
=====================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x532fc60..0x532fcc8 (104 B) **matches** one
rustc 1.95.0 rebuild once its two call fields are placed at the
foundation callees 0x4dc91f0 (L1Map entry) and 0x4da56b0
(`Entry::or_default`). One new window (104 B) is registered; the callees
are registered by foundation packets and earn no credit here.

Observations (target)
---------------------

* The second timed router 0x55faa80 calls it directly at 0x55fb414 (the
  verifier checks that call instruction). A byte search over the whole
  image finds the 56-byte call-free prefix of the body only once
  (`records.json`, `call_free_prefix_hits_in_image`).
* With the exchange byte at +0x4e1d equal to zero, the result word at
  +0x10 becomes 0x92 and the result byte 0xf. Otherwise the payload byte
  at +0 is read; value 2 returns byte 0xe at once. Any other value makes
  `entry(exchange + 0x4b68, third argument)`, then `or_default` on the
  entry buffer, and stores the payload byte at +0x1c of the returned value;
  then byte 0xe.

Inferences
----------

* Result layout is the `Result<Success, ActionError>` model of
  RE-010-node115-signer-and-transfer-handlers (`Success::Unit` = 14, Err
  byte 15, error word at +0x10). Error 0x92 is a unit variant here.
* The payload is an `Option<bool>` (niche 2 = None) and the source is
  `if let Some(f) = a.flag { ex.map.entry(user).or_default().flag = Some(f) }`
  after an `if !ex.on { return Err(..) }` gate.
* Field names, the map value type (only the `Option<bool>` at +0x1c is
  fixed by the bytes) and the action name are unknown; `main.rs` uses
  stand-ins with the observed offsets (0x4b68 map, 0x4e1d flag).

Method
------

`verify.py` compiles `main.rs` twice with `-Copt-level=3
-Coverflow-checks=yes --edition 2021 -Ccodegen-units=16 -Clto=thin`,
requires exactly two call relocations (to `entry` and `or_default`),
writes S+A-P for each at the foundation callee VAs and compares all
104 bytes. Unplaced, 96 bytes agree (the other 8 are the two call fields).
832 single-bit flips fail. The first scratch probe with this shape gave
0 unmatched normalized instructions, so no negative variants were tried.
`offline.log` records the commands and outputs.

Unknowns: callee bodies (not compared here), unwind/CFI bytes, names,
the router arm number and whole-module identity. No gate change.
