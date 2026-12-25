# RE-004 (#3908): who pays a fee in quote tokens (0x54e46c0, 0x54e50b0)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

| #115 extent | bytes | raw-equal | in relocation fields | other differences | earlier candidate |
| --- | --- | --- | --- | --- | --- |
| 0x54e46c0..0x54e50ad | 2541 | 2459 | 100 | 0 | 2566 B |
| 0x54e50b0..0x54e5a9d | 2541 | 2459 | 100 | 0 | 2566 B |

Replaces the two extent-mismatch candidates of `RE-004-i3908-p02v-assets-near-miss-extents` under the same window ids. Raw-equal
counts include bytes of relocation fields that happen to be equal. The bodies are unlinked: relocation fields are masked in the
comparison, and their destinations are read from #115 (one address per symbol). 6 constants behind relocations are compared as
well: in each body the text `quote token (e.g., 1 USDC or USDT)`, the text `USDC` and the panic Location `spot_meta.rs:119:33`
(line, column, file name). The unwind program and the exception table are not compared here.

## Observed

The two functions differ only in where the state keeps the clearinghouse rows (+0x7c0 and +0x1330). Steps: fee 0 gives the empty
payer. The sent token alone is tried if its status byte is 0, else all tokens with status 0. For each: status check with the errors
0x10a, 0xfa and 0x176, fee limit `u64::MAX / 10_000`, units from 0x3c49360 and 0x4217e60, plus the extra amount for the sent token
(error 0x154 on overflow), then the balance check 0x3bf4fa0, else a clearinghouse row in the same token with enough free amount
(0x446bdd0). If none pays, error 0x105 carries the name of the only token, or the general text, and the list of tried amounts.

## What closed the difference

The model is that of the earlier packet. Changes, found one by one from the machine code:

1. The status reads, the checked sum and the choice of the name are functions of other codegen units without `#[inline]`. The caller
   sees them only after the thin-LTO import.
2. The checked sum takes its error through `map_or`, so the branch has no weight for a rare overflow; the overflow exit then stands
   before the exits for the name. The error it drops is dropped out of line (0x5630000).
3. The name for the error is made by one function that returns the `String`.
4. The list of tried amounts starts with `Vec::with_capacity(0)`. LLVM removes the call, but its unwind edge puts the clean-up of
   the token list before that of the tried list. Block placement then does not duplicate the second capacity test in the landing pad.

These forms give the bytes; they are not proved to be the original text. For point 4 any call that may unwind between the two lists
is a candidate. Names are descriptive, not observed.

Build devices, no claim about the node: callees with stand-in bodies that may unwind, the error enum model of
`RE-001-i3925-vaults-error-drop`, the unused `minus` beside `plus` (two users keep the drop of the error out of line).

## Reproduce

```sh
python3 -B research/work-items/RE-004-node115-quote-fee-payer/verify.py --rebuild --self-test
python3 -B tools/run_tests.py --only tests/test_quote_fee_payer_115.py
```

`offline.log` is the recorded run. No gate changes.
