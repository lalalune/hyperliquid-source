RE-010 · SystemSendAsset key selector 0x285c210 and twin 0x58c08c0
==================================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDEs 0x285c210..0x285c2f1 and 0x58c08c0..0x58c09a1
(225 B each) **match** one rustc 1.95.0 rebuild once its three PC-relative
call fields are placed (two at 0x44e0810, one at 0x451e890). 213/225
bytes agree unplaced; the other 12 are the call fields. Two new windows
(450 B) are registered; callees earn no credit.

Observations (target)
---------------------

* Key-selector table entry 71 (SystemSendAsset, tag 0xcd) forwards the
  payload to 0x285c210 (`action-dispatch-tag-tables-115/arms.tsv`).
* The payload words at +0x10, +0x18 and +0x20 are loaded before any
  check. If the dword at +0 is 1, the qword at +8 must be below context
  +0x7d0, else the result word is 0x156. On success a word 0x156 is
  built on the stack and passed to 0x44e0810 (the error destructor).
  The same is done for the pair at +0x10/+0x18. The word at +0x20 must be
  below context +0xb8, else 0xfa. The six qwords passed to 0x451e890 are
  the two rebuilt option tags/values and Token(+0x20); success is 0x1a2.
* 0x58c08c0 has the same instructions; only call displacements differ.

Inferences
----------

* The payload starts with two `Option<usize>` DEX indices and a token
  index, matching the transfer-handlers description of SystemSendAsset.
* The eager error and destructor call are `ok_or(Error::UnknownDex)?` on
  a lookup, inside `map(..).transpose()?`; the target rebuilds the option
  tags rather than reusing the loaded ones. `main.rs` destructures the
  payload by value. The pair-load order and an out-of-line Error
  destructor were necessary in the probes; the names and the real Error
  type are not established.
* 0x44e0810 is a large u16-switched destructor, consistent with
  `drop_in_place::<Error>`; this packet only binds the call address.

Method
------

`verify.py` compiles `main.rs` twice with `-Copt-level=3
-Coverflow-checks=yes --edition 2021 -Ccodegen-units=16 -Clto=thin
-Cno-prepopulate-passes -Cpasses=function(memcpyopt),default<O3>` (the
pass order from the key-selector-body packet), requires the relocation
order drop, drop, `BTreeSet::from_iter`, writes S+A-P for each copy and
compares all bytes of both FDEs. Every one of 1,800 single-bit flips of
the placed body fails. The control build without the two pass flags has
the same size but 2 of 64 instructions differ, so it does not match.

Negative probe results during development (scratch, not replayed): a
reference parameter without destructuring and reusing the loaded option
tags gave 31 to 49 unmatched instructions.

Unknowns: why two copies exist, the destructor body, unwind/CFI bytes,
callers, source names and whole-module identity. No gate change.

Replay
------

```sh
python3 research/work-items/RE-010-node115-asset-keys-285c210/verify.py
python3 -m unittest -v tests.test_action_dispatch_asset_keys_115
(cd research/work-items/RE-010-node115-asset-keys-285c210 && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates `records.json`, `rebuilt.hex` and
`rebuilt-58c08c0.hex`. [offline.log](offline.log) records the commands and outputs.

Change types: non-ui
