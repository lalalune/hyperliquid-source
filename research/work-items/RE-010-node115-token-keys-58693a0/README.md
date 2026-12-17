RE-010 · Token-key arm 0x58693a0
================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x58693a0..0x58693f3 (83 B) **matches** a
rustc 1.95.0 rebuild once its single PLT32 call field is placed at
0x451e890. 79/83 bytes agree unplaced; the other 4 are that call field.
The FDE 0x283cbf0..0x283cc43 is a byte twin: the same rebuilt body placed
at 0x283cbf0 equals its 83 bytes too. Two new windows (166 B) are
registered; nothing else is credited.

Observations (target)
---------------------

* `rdi` = result, `rsi` = pointer to a word, `rdx` = context. The word is
  compared unsigned with context +0xb8. If it is not below, the result
  word is 0xfa.
* Otherwise six qwords at `rsp` are 0, ?, 0, ?, 4, word (by increasing
  address) and `rsp` is passed with result +8 to 0x451e890. The result
  word is then 0x1a2.
* Callers: 0x4e0fdd1 and 0x4e10141 (the second passes enum payload +8).
* 0x283cbf0 has the same instructions; only its call displacement differs.
* 0x451e890 is the `BTreeSet<AdmissionKey>::from_iter` collector matched
  by [transfer-handlers](../RE-010-node115-transfer-handlers/README.md).

Inferences
----------

* The six qwords are the `keys(token, None, None)` iterator from
  `src/action-dispatch/src/transfers.rs`: two absent DEX endpoints and
  `AdmissionKey::Token(token)` (tag 4). The key-selector UsdSend path
  writes 1, 0, 1, 0, 4, 0 for the same collector with two present DEX
  indices.
* 0x1a2 is the `Ok` niche of `Result<Selection, Error>` where `Error` is
  a `u16`-tagged enum using 0..=0x1a1; 0xfa is an unknown-token error.
  `main.rs` models this with three variants. The real error name, the
  context type and the field at +0xb8 (a token count or vector length)
  are not established.

Method
------

`verify.py` compiles `main.rs` twice with `-Copt-level=3
-Coverflow-checks=yes --edition 2021 -Ccodegen-units=16 -Clto=thin` and
the pass order found by the
[key-selector-body](../RE-010-node115-key-selector-body/README.md)
packet: `-Cno-prepopulate-passes -Cpasses=function(memcpyopt),default<O3>`.
It requires one PLT32 relocation to `BTreeSet::from_iter`, writes
S+A-P for 0x451e890 and compares all 83 bytes with the target. Every one
of 664 single-bit flips of the placed body fails. The control build
without the pass flags has the same size but 8 of 20 instructions differ
(register choice and the result +8 `lea` after the stores), so it does
not match.

Unknowns: why two copies exist (separate instantiations or crates),
callee bodies beyond the cited window, unwind/CFI bytes, the
callers 0x4e0fdd1/0x4e10141, source names and whole-module identity.
No gate change.

Replay
------

```sh
python3 research/work-items/RE-010-node115-token-keys-58693a0/verify.py
python3 -m unittest -v tests.test_action_dispatch_token_keys_115
(cd research/work-items/RE-010-node115-token-keys-58693a0 && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates `records.json`, `rebuilt.hex` and
`rebuilt-283cbf0.hex` (the same body placed at the twin).
[offline.log](offline.log) records the commands and outputs.

Change types: non-ui
