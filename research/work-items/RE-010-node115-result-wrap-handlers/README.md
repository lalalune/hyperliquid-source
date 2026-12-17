RE-010 · Arm 20 vote_global and arm 24 validator_l1_update_reference_oracle
==========================================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; no captured program ran.

Result: six complete FDEs **match** two rustc 1.95.0 functions once
their call fields are placed at each copy callees. Four new windows are
registered: the three oracle update copies (3 x 208 B) and the
vote_global copy 0x543ae20 of the second timed router (169 B), 793 B in
all. The vote_global copies 0x29492f0 and 0x543aed0 were registered
concurrently by the RE-010 router-request-wrappers packet and are only
corroborated here (already registered, no credit). Callees earn no
credit.

| Arm | FDE | Router call | Callees (not compared) |
| --- | --- | --- | --- |
| 20 vote_global | 0x29492f0..0x2949399 | 0x2bdc372 (direct 0x2bdbaa0) | 0x2936420, 0x2bf00f0 |
| 20 vote_global | 0x543aed0..0x543af79 | 0x55fa26e (timed 0x55f99b0) | 0x542ddb0, 0x54cd440 |
| 20 vote_global | 0x543ae20..0x543aec9 | 0x55fb33e (timed 0x55faa80) | 0x542ddb0, 0x54ccef0 |
| 24 validator_l1_update_reference_oracle | 0x273fdb0..0x273fe80 | 0x2bdc187 (direct) | 0x2bf1e90 |
| 24 validator_l1_update_reference_oracle | 0x534bc90..0x534bd60 | 0x55fa083 (timed 0x55f99b0) | 0x54ce5a0 |
| 24 validator_l1_update_reference_oracle | 0x534bd60..0x534be30 | 0x55fb153 (timed 0x55faa80) | 0x54cd990 |

Observations (target)
---------------------

* vote_global never reads its payload. It fills a 0xf0-byte stack value
  through the first callee, passes exchange, user and that value to the
  second, and maps word 0x1a2 to result byte 0xa with the returned byte
  at result +1; an error goes to +0x10 under byte 0xf.
* The oracle update passes exchange, user and the payload pointer to its
  callee and maps success to byte 0xc with the 24 returned bytes at
  result +8.

Inferences
----------

* Same result types and inner/perform split as
  RE-010-node115-signer-and-transfer-handlers, with
  `let r = f(..)?; Ok(Success::A10(r))` and `Ok(Success::A12(r))`. The
  byte and 24-byte success payloads are inferred from the stores; the
  24-byte type is not distinguished ([u64; 3], a tuple and Vec<u64>
  compile to the same bytes here). The 0xf0-byte value is modelled as a
  separately built ballot. Names are inferred.

Method
------

`verify.py` compiles `main.rs` twice with `-Copt-level=3
-Coverflow-checks=yes --edition 2021 -Ccodegen-units=16 -Clto=thin`,
requires the call relocations in order (ballot, vote; update), writes
S+A-P for each copy and compares all bytes. Unplaced, 162/169 and
205/208 bytes agree (the rest lie in call fields). Every single-bit flip
of each placed body fails. The verifier checks the six router calls.

Unknowns: callee bodies, unwind/CFI bytes, names and whole-module
identity. No gate change.

Replay
------

```sh
python3 research/work-items/RE-010-node115-result-wrap-handlers/verify.py
python3 -m unittest -v tests.test_action_dispatch_result_wrap_115
(cd research/work-items/RE-010-node115-result-wrap-handlers && sha256sum -c MANIFEST.sha256)
```

Passing --write regenerates records.json and the six START.hex files.
[offline.log](offline.log) records the commands and outputs.

Change types: non-ui
