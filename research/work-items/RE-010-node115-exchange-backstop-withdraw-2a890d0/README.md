# RE-010 #3919: backstop withdrawal guard 0x2a890d0 and its two copies

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`.

Question: which source gives the complete FDEs of the backstop withdrawal? The earlier candidate
([RE-007-i3920-pdi-lookup-guard-partial](../RE-007-i3920-pdi-lookup-guard-partial/)) had the length but 78 other bytes.

| FDE | Bytes | Raw equal | Outside 6 fields |
| --- | ---: | ---: | ---: |
| [0x2a890d0,0x2a892ea) | 538 | 516 | 514 / 514 |
| [0x559ff80,0x55a019a) | 538 | 519 | 514 / 514 |
| [0x55a01a0,0x55a03ba) | 538 | 519 | 514 / 514 |

One compiled body, [withdraw](harness/withdraw.rs), equals all three.

## What the source had to say

* The accepted amount is one value: `amount.unwrap_or(outcome.taken)`. The outcome is refused when an attempt was lowered
  **or** that value differs from the amount taken. The target tests the byte at +0x110 first. The candidate spelled the
  second half as a test on the option, and LLVM then put the mismatch first.
* The outcome is bound inside a block and moved out of it (two 0x10f-byte copies in the target). With
  `let outcome = outcome;` instead, the drop of the refused outcome shares its return and 65 bytes differ.

## Observations

* Arguments: a record { state, 20-byte user }, a token and an optional amount. `Some(0)` returns 17, which is `Ok(())`.
* The query holds the user, the 12 bytes at state+0x60, the token, request 3, the amount, state+0x80 and state+0x6c8.
  The simulation reads state+0x670 and returns 0x118 bytes: 2 is no outcome (success), 3 an error passed on.
* A refused outcome returns status 12 and drops the map at +0xb0. An accepted one goes to the store with operation 3.
* The meaning of the values comes from [RE-010-node115-backstop-withdrawal](../RE-010-node115-backstop-withdrawal/).

## Ownership

0x2a890d0 is on the exchange list. The two copies had no owner of their own; they are the same body, and their stores
0x55a12e0 and 0x55a07e0 lie in the run of `l1/src/exchange` functions (RE-001-node115-open-lead-rulings).

## Operands

`verify.py` follows every field into the node ([offline.log](offline.log)). The simulation (0x27622f0; 0x5491190 in the
copies) and the store (0x2a89500, 0x55a12e0, 0x55a07e0) are **stand-ins** here: only their interfaces are modelled. The
freeing function is an undefined symbol of the build (`_rjem_sdallocx`; #115 has jemalloc's there). `dying_next` is the
same library function for the same 40-byte rows, but this build does not reproduce its body (938 bytes, 958 here).

The harness gives the store a second caller and the map a second consumer, as in the node. Names are ours. No gate changes.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-backstop-withdraw-2a890d0
sh $d/build.sh work/withdraw
python3 -B $d/verify.py --objects work/withdraw
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_backstop_withdraw_2a890d0_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. No node code is run.
