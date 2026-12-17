RE-010 · Arm 34 token_delegate and arm 42 vault_distribute handlers
===================================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: six complete FDEs match two rustc 1.95.0 rebuilt functions
**relocation-qualified**: every byte outside the single PLT32 call field
is equal. The six windows (3 x 186 + 3 x 180 = 1,098 B) are registered
with the unplaced rebuilt bodies as source and the call field as a
declared relocation, so raw-equal credit is 3 x 183 + 3 x 177 = 1,080 B;
the 18 call-field bytes are relocation bytes. Callees earn no credit.

Review follow-up (audit 2026-12-17): earlier the windows pointed at
placed bodies whose call rel32 was written from the target callee
address, so 18 B of raw-equal credit were target-derived. The placed
START.hex files are removed; `rebuilt-token_delegate.hex` and
`rebuilt-vault_distribute.hex` are the unplaced compiler bytes, and each
copy record in records.json lists its relocation field with the
destination resolved from the target (not compared).

| Arm | FDE | Router call | Callee (not compared) |
| --- | --- | --- | --- |
| 34 token_delegate | 0x2385470..0x238552a | 0x2bdbeb5 (direct 0x2bdbaa0) | 0x2c68bb0 |
| 34 token_delegate | 0x532f800..0x532f8ba | 0x55f9db1 (timed 0x55f99b0) | 0x55f3d50 |
| 34 token_delegate | 0x532f8c0..0x532f97a | 0x55fae81 (timed 0x55faa80) | 0x55f4020 |
| 42 vault_distribute | 0x283cf80..0x283d034 | 0x2bdc6ca (direct 0x2bdbaa0) | 0x2bddac0 |
| 42 vault_distribute | 0x5330160..0x5330214 | 0x55fa5c6 (timed 0x55f99b0) | 0x54a6000 |
| 42 vault_distribute | 0x53300a0..0x5330154 | 0x55fb696 (timed 0x55faa80) | 0x54a53c0 |

Observations (target)
---------------------

* Arm names come from the direct router rows of
  `RE-010-node115-dispatch-switches/arms.tsv`. The verifier checks all six
  router call instructions.
* token_delegate copies the 20 bytes at payload +0x30 to the stack, loads
  the word at +0x20 and compares it unsigned with 0x0ccc_cccc_cccc_cccc.
  Below: the callee gets the exchange, the unchanged user argument, the
  copied 20 bytes, the word and the byte at +0x45.
* vault_distribute copies the 20 bytes at +8 and compares the word at +0.
  Below: the callee gets the exchange, the user, the copy and the word.
* Not below: result byte 0xf, error word 0x154 and the word at result
  +0x18. Callee word 0x1a2 gives byte 0xe with an immediate return,
  otherwise the 0x70-byte error is copied to +0x10 under byte 0xf.
* Other callers of 0x53300a0 (0x54f7ee4) and 0x5330160 (0x552a4d4) exist
  and are not examined here.

Inferences
----------

* Same result types and source shape as
  RE-010-node115-reserve-weight-handlers (arm 66): an inner/perform split
  with `match f(..) { Ok(()) => {}, Err(e) => return Err(e) }` inside the
  bound check. The 20-byte copies are `User` values (validator, vault);
  the byte at +0x45 is read as a bool (undelegate) and +0x44 is another
  byte. Names are inferred.
* Loading the address before the amount mattered: with the amount first,
  token_delegate differs in 3 of 46 instructions (scratch, not replayed).

Method
------

`verify.py` compiles `main.rs` twice with `--target
x86_64-unknown-linux-gnu -Copt-level=3
-Coverflow-checks=yes --edition 2021 -Ccodegen-units=16 -Clto=thin`,
requires one call relocation per function to its inner callee, writes
S+A-P for each copy and compares all bytes, and checks that the unplaced
body differs from the target only inside the call field. Unplaced, 183/186
and 177/180 bytes agree (the rest lie in the call fields). Every single-bit
flip of each placed body fails (1,488 or 1,440 per copy).

Unknowns: callee bodies, unwind/CFI bytes, names and whole-module
identity. No gate change.

Replay
------

```sh
python3 research/work-items/RE-010-node115-limit-handlers/verify.py
python3 -m unittest -v tests.test_action_dispatch_limit_handlers_115
(cd research/work-items/RE-010-node115-limit-handlers && sha256sum -c MANIFEST.sha256)
```

Passing --write regenerates records.json and the two rebuilt-FN.hex files.
The test skips the rebuild when rustc 1.95.0 for x86_64-unknown-linux-gnu
is unavailable, and skips entirely without capstone or the node file.
[offline.log](offline.log) records the commands and outputs.

Change types: non-ui
