RE-010 · Arm 66 reserve_request_weight handlers (3 x 153 B)
===========================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDEs 0x285e2d0, 0x58c2300 and 0x58c23a0 (153 B each)
**match** one rustc 1.95.0 rebuild once its single call field is placed
at each copy own callee. Three new windows (459 B) are registered;
callees earn no credit.

| FDE | Router call | Callee (not compared) |
| --- | --- | --- |
| 0x285e2d0..0x285e369 | 0x2bdbcac in direct router 0x2bdbaa0 | 0x2c69b70 |
| 0x58c2300..0x58c2399 | 0x55f9ba8 in timed router 0x55f99b0 | 0x55f5cc0 |
| 0x58c23a0..0x58c2439 | 0x55fac78 in timed router 0x55faa80 | 0x55f5af0 |

Observations (target)
---------------------

* The direct router entry is `reserve_request_weight`, arm 66
  (`RE-010-node115-dispatch-switches/arms.tsv`). Each router calls its copy
  directly; the verifier checks those three call instructions.
* Each copy loads the payload word at +0 and compares it unsigned with
  0x0ccc_cccc_cccc_cccc. Not below: result byte 0xf with error word 0x154
  and the value at result +0x18. Below: the callee gets the exchange
  (the router fourth argument), the unchanged third argument, the value
  and payload +8. A 0x1a2 word from the callee gives result byte 0xe;
  otherwise the 0x70-byte error is copied to result +0x10 under byte 0xf.

Inferences
----------

* The result is `Result<Success, ActionError>` exactly as modelled in
  RE-010-node115-signer-and-transfer-handlers (`Success::Unit` = 14,
  `ActionError::Overflow(u64)` = 0x154, same limit as its arm 70).
* The source shape is the inner/perform split used there, with
  `match reserve(..) { Ok(()) => {}, Err(e) => return Err(e) }` inside
  the bound check and `Ok(Success::Unit)` after it.
* The payload names, its tail at +8 and the callee name are inferred.

Method and negative results
---------------------------

`verify.py` compiles `main.rs` twice with `-Copt-level=3
-Coverflow-checks=yes --edition 2021 -Ccodegen-units=16 -Clto=thin`,
requires one call relocation to `reserve`, writes S+A-P for each copy
callee and compares all bytes. Unplaced, 150, 149 and 149 bytes agree
(the rest lie in the call field). 1,224 single-bit flips per copy fail.

Scratch probes (not replayed here) used the same flags: `reserve(..)?`
inside the check gave 10 of 42 instructions unmatched (the success return
is not tail-duplicated, as in arm 70 at 0x534b540); `match` returning the
result directly or `map(|()| Success::Unit)` gave 19; an early `>=`
return gave 16. The memcpyopt-first pass order did not change any result.

Unknowns: callee bodies, unwind/CFI bytes, names and whole-module
identity. No gate change.

Replay
------

```sh
python3 research/work-items/RE-010-node115-reserve-weight-handlers/verify.py
python3 -m unittest -v tests.test_action_dispatch_reserve_weight_115
(cd research/work-items/RE-010-node115-reserve-weight-handlers && sha256sum -c MANIFEST.sha256)
```

Passing --write regenerates records.json and the three START.hex files.
[offline.log](offline.log) records the commands and outputs.

Change types: non-ui
