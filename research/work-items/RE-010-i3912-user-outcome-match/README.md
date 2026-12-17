# RE-010 · #3912 · UserOutcome execution

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d667876e4`. These are the three `UserOutcome` executors in the
action-wire closure dossier.

| FDE | Record | Raw equal | Equal outside RELA | Placed |
| --- | --- | ---: | ---: | ---: |
| 0x283b5b0..0x283bf9d | node | 2,444/2,541 | 2,441/2,441 | 2,541 |
| 0x567c830..0x567d21d | replica | 2,460/2,541 | 2,441/2,441 | 2,541 |
| 0x567d220..0x567dc0d | replica, +0xb70 | 2,460/2,541 | 2,441/2,441 | 2,541 |

## Evidence

Change types: non-ui

Proof of change: [outcome.rs](outcome.rs) is one source for all three
bodies. `--cfg=wide` adds 0xb70 bytes to the opaque gap before the fee
table, which moves fees, vaults and the flag to 0x1348, 0x1588 and 0x170a.
Nothing else differs between the two builds.

The order is now fixed by the match. The enabled byte is tested first
(error 146), then paused (rejection 7), then vault membership of the user
(error 21). Any amount present must be at most 100 bytes long (error 344
keeps the string), parse, and scale to a multiple of 100,000 (error 340).
Only then does the four-way dispatch run:

- Split resolves the outcome, quotes it and looks up its token. Either
  lookup failing gives rejection 8, and the callee's own code is dropped.
- Merge and MergeQuestion accept an absent amount and pass the flag and
  fee table to the planner.
- Negate resolves the question before the outcome.

Merge, MergeQuestion and Negate apply a plan when there is one and use
status 0x25 when there is none. A planner error byte becomes the status
and does not return early. All four arms end in the same finishing call.

Test results: [verify.py](verify.py) compiles both layouts twice and takes
the extents from `.eh_frame`. It masks only the 25 four-byte object RELA
fields, each with addend −4. [bindings.json](bindings.json) lists the
destinations, which were read from the target operands. The verifier then
requires every repeated use of a symbol to agree, every GOT slot to carry
the listed `.rela.dyn` entry, every callee to start an FDE, and the body
and the four-entry jump table to equal the target after placement.
[Records](records.json) hold hashes, bindings and raw differences for the
[rebuilt bodies](rebuilt.hex). Table bytes receive no code credit.

Runtime logs: [validation.txt](validation.txt) is the offline output. Each
copy rejected all 2,541 single-byte changes, 25 shifted bindings and 16
table changes. Both `Location` records name
`l1/src/action/user_outcome.rs`, at 55:56 for the quote and 59:26 for the
split. No target code ran, and the rebuilt bodies were not executed here.

## Limits

- Type names, payload sizes and the module layout are inferred. The
  `Book`, `amount`, `ledger` and `users` modules were chosen because they
  reproduce the observed inlining. Other arrangements also match, so this
  one is not evidence of the original module structure.
- `extern` items and the three `ledger` bodies stand for separate target
  functions. They set call shape only and receive no credit here.
- The vote_global bodies 0x28cd7a0, 0x538cd30 and 0x5397b50 are still
  unmatched, so the component identity gate stays open.

Reproduce with Linux x86-64 rustc 1.95.0 (LLVM 22.1.2):

```sh
d=research/work-items/RE-010-i3912-user-outcome-match
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
