# RE-010 #3919: TokenDelegate front end and its self-undelegation lock deadline

- Component ID: `exchange` (TokenDelegate user action `0x2c68bb0`), validating the landed
  `node115-staking` model `DelegationState::handle_token_delegate`
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `b2fcd7c93` (main when the table was first derived); `e6498bc2a5bb0392f95ac77397a2e2bcf2c63d4d`
  for the review correction below
- Claim status: observation for the decision table (target bytes interpreted, staking calls stubbed); the
  model correction is an inference from a shared call target, stated below
- Scope included: the whole FDE `0x2c68bb0..0x2c68e80` (160 instructions) from its real entry. Excluded: the
  bodies of `0x3c34fd0`, `0x3c3a0b0`, `0x46f40b0`, `0x243c970` and the deadline `0x3d66200`; their results are
  scenario inputs.

A second user-admission path into the same ledger call as the validator registration
(`RE-010-node115-validator-register-self-delegation`): the action reaches `0x3c34fd0` through slot `0x64e7e70`.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-token-delegate-lock-deadline/verify.py
(cd research/work-items/RE-010-node115-token-delegate-lock-deadline && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test token_delegate_deadline
python3 research/work-items/RE-010-node115-token-delegate-lock-deadline/mutants.py
```

Ubuntu 24.04, Python 3.12.3 with `tools/x86_115.py`, rustc 1.95.0. `offline.log` keeps the verifier output, the
failing run of the new test on the unchanged model, the passing runs afterwards, and the review correction's runs. The binary is never executed.

## Evidence

`verify.py` checks the exact FDE, 12 instruction witnesses, the call census (`0x2c68bea`, `0x2c68cdc`,
`0x2c68d79`, `0x2c68da5`, `0x2c68db1`, `0x2c68e40`), the relative slots `0x64e7e70 -> 0x3c34fd0`,
`0x64e7e78 -> 0x3c3a0b0`, `0x64e7e80 -> 0x46f40b0` and `0x64e7e88 -> 0x3d66200`, and that manual unjail
`0x3c3ce4d` and both profile clocks `0x3c3eb71`/`0x3c3ebe4` call through the same slot `0x64e7e88`. The
constant loaded at `0x2c68e38` is `.rodata 0x459058` = `0x417e187e00000000` = 31557600.0 (365.25 days).

Arguments: `rdi` output, `rsi` Exchange, `rdx` user, `rcx` validator, `r8` amount, `r9b` raw undelegate byte.
Interpreted over 20 scenarios (`vectors.tsv`):

| Input | Result |
| --- | --- |
| 32-bit `Exchange+0x80 != 1` (0 and 2 tested) | `0x10a` before anything else |
| amount 0 | `0x33` (after the pre-built `0x10a` record is dropped) |
| raw byte 0 | block mode 2, word 8 = 0 |
| raw byte 1, user != validator | mode 0, word 8 = 0 |
| raw byte >= 2 (2 and 255 tested) | mode 1, word 8 = the raw byte |
| raw byte 1, user == validator | registration time from slot `0x64e7e78` (an error record is returned verbatim); then the chain's set from slot `0x64e7e80` searched by `0x243c970`: a hit gives mode 0 with word 8 = `Exchange+0x1090` without a deadline (a non-null lookup falls through `0x2c68db9` to `0x2c68dbb`), even when the lock has expired (`self_exempt_expired`); a miss calls slot `0x64e7e88` with the registration time and 31557600.0 |
| deadline vs `Exchange+0x60` | compared as signed `i32`, then unsigned seconds, then unsigned nanos; strictly earlier gives word 8 = 0, equal or later gives `Exchange+0x1090` |
| callee error | the 112-byte record is returned verbatim |

Corruption controls, each changing the table: signed date compare made unsigned (`0x2c68e4f`), unsigned seconds
made signed (`0x2c68e5c`), strict nanos made inclusive (`0x2c68e69`), exemption inverted (`0x2c68db9`), delegate
mode 1 (`0x2c68c4f`), zero amount allowed (`0x2c68bf2`). Rows changed: 1, 1, 1, 10, 3 and 18.

## Implementation and comparison

`src/node115-staking/tests/token_delegate_deadline.rs` replays every row through
`DelegationState::handle_token_delegate` (landed by the staking lane). Mode and floor are not exposed, so each row
is set up to make them observable: a full undelegation of a 500 delegation whose lockup has expired returns `0x145`
under the requirement floor and succeeds with floor 0 or in mode 1. All 20 rows agree on the model, including
the five floor-0 and six requirement rows and both comparison boundaries. Each row's registration time is placed
relative to now as its deadline relation says, so the exempt rows replay with the lock both at its boundary
(`self_exempt`) and expired (`self_exempt_expired`).

Correction: the model computed the lock as `add_secs_saturating(registered_at, 31_557_600)`, while the target uses
the deadline behind slot `0x64e7e88`, which `node115-staking` already models as `JailingTime::cooldown_deadline`
for manual unjail and the profile clocks (`RE-008-node115-staking-crate-map/leap-cooldown`, checked there against
the vendored date library). The two differ when the registration time carries a leap-second fraction: for
registration at `(799634, 86399, 1.5e9)` and now `(800000, 21599, 999999999)` the shared deadline has expired
(`(800000, 21599, 5e8)`) and the old computation had not (`(800000, 21599, 1.5e9)`), so the old model refused with
`0x145`. The new test failed on the unchanged model and passes after the one-line change in `delegation.rs`.
Inference boundary: the deadline body itself was not interpreted here.

## Results and limitations

- 20/20 rows reproduced by the model; 6/6 binary controls detected; one model divergence corrected; the
  exemption mutant MC is killed (`mutants.py`). No gate is requested; all gates stay false.
- Unresolved: whether `0x3c34fd0` reads word 8 in mode 1 (the target passes the raw byte; the model ignores it),
  the error tag `0x3c3a0b0` returns for an unknown validator (the model uses `0x95`; the stub chose it), and the
  contents of the per-chain set `0x46f40b0` returns.
- Next question: interpret `0x3c34fd0`'s prefix up to its first write to fix the mutation frontier of the refusals
  `0x95`, `0x9b`, `0x10c` and `0x10b` that both paths can reach.

## Correction after review (round 1)

The bytes reviewer found that the only exemption row, `self_exempt`, used the deadline relation `equal`, which the
replay turns into a registration exactly 31557600 s before now. The deadline path then also keeps the requirement
floor, so a model without the exemption (mutant MC, `if false && self.permanent_self_delegation_validators...`)
passed the whole suite. The target never reads the deadline on a set hit (`0x2c68db6 test %rax,%rax`,
`0x2c68db9 je 0x2c68e2e`, else `0x2c68dbb` loads `Exchange+0x1090`). The row `self_exempt_expired` (exempt, deadline
`less_major`) was added; the interpreter records `regtime;exempt:3;lookup;delegate:0:777000:500` with no deadline
call, and the 19 original rows are unchanged. `mutants.py` applies MC: on the previous table it survived, on the new
one the replay fails with `0x1a2` against the expected `0x145` (both runs in `offline.log`). The model was right.
