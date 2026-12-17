# RE-010 #3919: registration stores the action's disable byte in the +0xd0 profile row that 0x3c34fd0 refuses on

- Component ID: `exchange` (register path of `l1/src/exchange/impl_user.rs:195:40`, owner `0x2c77640`), through the
  action clone `0x2cd8480`, the registration callee `0x3c3d480` (slot `0x64e7f10`) and the ledger call `0x3c34fd0`
  (slot `0x64e7e70`)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `032f209ada40c5ab18a747e4cbe4e7d9c627a0eb` (origin/main when the table was derived)
- Claim status: observation for `flag.tsv` (target bytes interpreted; the stubs are listed below); inference where
  marked
- Scope included: the clone `0x2cd8480` (register variant), `0x3c3d480` from its entry along the register variant with
  the profile wrapper `0x3c3a700`, the primitive profile check `0x469b540`, the retained-signer search `0x455a9e0`, the
  profile insert `0x3cdd700` with its ring search `0x4554cb0`, ring insert `0x4549ea0` and row move `0x4577ce0`, and
  the `+0x10` / `+0x288` helpers of `RE-010-node115-validator-registration-rows`, all as real code; then
  `0x3c34fd0` in mode 2 up to `0x3c355e1`. Excluded: the tree representation of the `+0xd0` map (demotion
  `0x3db1470`, promotion `0x3894aa0`, tree insert `0x3711030`), the ring grow path (slot `0x64ead28`), the body of the
  per-chain set accessor `0x46f3fc0`, the jail call `0x3c35a10` (every clone has `+0x60` set), the other action
  variants and everything in `0x3c34fd0` after `0x3c355e1`.

Review round 2 (evidence reviewer, finding 1) of `83dd6e5d2`: the exchange composite tests were said to check the rows
registration creates, but every registration ran with the disable flag clear, so mutant A3 (`profile_disabled: false`
at `src/node115-staking/src/validator_lifecycle.rs:535`) survived. `RE-010-node115-validator-registration-rows` stubs
`0x3c3a700` and `0x3cdd700`, so the path of the flag into the `+0xd0` row was not interpreted either. This packet
interprets it and the refusal it causes, and adds the test.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-registration-profile-flag/verify.py
(cd research/work-items/RE-010-node115-registration-profile-flag && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/exchange cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test validator_register
bash research/work-items/RE-010-node115-registration-profile-flag/mutants.sh
```

Ubuntu 24.04, Python 3.12.3 (standard library and `tools/x86_115.py`), rustc/cargo 1.95.0. `verify.py --write`
regenerates `flag.tsv`; without it the derived table must match byte for byte (about 1 s). `offline.log` holds the
output of all four commands. The binary is never executed.

## Evidence

Static checks in `verify.py`: exact FDE extents of the owner `0x2c77640..0x2c77ba5` and the ten functions above
(3,891 instructions decoded), the `R_X86_64_RELATIVE` targets of slots `0x64e7f10` (`0x3c3d480`), `0x64e9650`
(`0x469b540`), `0x64e5be8` (`0x46f3fc0`), `0x64df480` (allocator `0x6355830`) and `0x64df4a0` (deallocator
`0x635de30`), seven direct call sites and the raw bytes of 39 instructions. The byte the owner tests is the byte the
delegate tests:

| Step | Address | Instruction |
| --- | --- | --- |
| owner tests action `+0x50` when `initial_wei \| requirement != 0` | `0x2c778c8`, `0x2c778d2` | `cmpb $0x0,0x50(%rcx)`, else `0x10c` |
| owner clones the action into `rsp+0xf0` | `0x2c77a05`, `0x2c77a08` | `mov %rcx,%rsi`, `call 0x2cd8480` |
| clone copies byte `+0x50` alone | `0x2cd8554`, `0x2cd8598` | `movzbl 0x50(%r14),%eax`, `mov %al,0x50(%rbx)` |
| owner passes the clone as `r9` to the registration | `0x2c77a39`, `0x2c77a3c` | `mov %rbx,%r9`, `call *0x64e7f10` |
| registration hands it to the wrapper as `r8` | `0x3c3d491`, `0x3c3d859`, `0x3c3d85f` | `mov %r9,%r14`, `mov %r14,%r8`, `call 0x3c3a700` |
| wrapper copies the 0x58-byte profile, word `+0x50` included | `0x3c3a720`, `0x3c3a724` | `mov 0x50(%r8),%rax`, `mov %rax,0x170(%rsp)` |
| ... and checks the copy through slot `0x64e9650` | `0x3c3a869`, `0x3c3a877` | `lea 0x120(%rsp),%rsi`, `call *0x64e9650` |
| primitive check returns it verbatim at output `+8` | `0x469b656`, `0x469b65a`, `0x469b68a` | `mov 0x50(%r14),%rax`, `mov %rax,0x58(%rbx)`, `movw $0x1a2,(%rbx)` |
| wrapper returns it at its output `+8` | `0x3c3a890`, `0x3c3a8fe`, `0x3c3ad55`, `0x3c3ad5d` | shift down 8 bytes, `mov %rax,0x58(%rbx)` |
| registration moves it to `rsp+0x260` and inserts it | `0x3c3d874`, `0x3c3d8db`, `0x3c3d935`, `0x3c3d962`, `0x3c3d96f` | `0x3cdd700(out, state+0xd0, user, rsp+0x260)` |
| insert, missing key: row = key, 4 bytes, profile (profile `+0x50` at row `+0x68`) | `0x3cdd8e5`, `0x3cdd8e9`, `0x4549f62`, `0x4549f76` | 0x70-byte rows |
| insert, present key: the value is replaced, the old profile returned | `0x3cddbf6`, `0x3cddaef` | `mov %rax,0x50(%r13)` |
| delegate: flag word bit 0 skips the profile check | `0x3c3517c`, `0x3c35189` | `testb $0x1,0x40(%rsp)`, `jne 0x3c35492` |
| delegate: value = row `+0x18`; value `+0x50 == 1` refuses | `0x3c35474`, `0x3c3547c`, `0x3c35487`, `0x3c3548c`, `0x3c355d7` | `cmpb $0x1,0x50(%r14)`, `movw $0x10c,(%rax)` |

Interpretation. Per scenario `verify.py` builds the register variant of the action (name and description strings,
commission 100, IP 8.8.4.4, signer `0x99` x 20, the disable byte, initial amount 0, jail-skip byte 1, padding `0xee`),
runs `0x2cd8480` (rdi = clone, rsi = action), then `0x3c3d480` as the owner calls it (rdi = output, rsi = state,
dl = chain 3, rcx = time, r8 = user, r9 = clone) on a state whose `+0x10`, `+0x1e8` and `+0x288` maps are empty rings
with room and whose `+0xd0` map is the scenario's ring, then `0x3c34fd0` twice on the resulting state (rdi = output,
rsi = state, rdx = a block with mode 2, flag word 0 or 1, amount 500, the same time, delegator `0x61..0x74`,
validator = the user, chain 3), stopping at `0x3c355e1`. Stubs (contracts only): the allocator (a fresh buffer),
memcpy, memmove, memcmp, the deallocator (recorded), `0x46f3fc0` (returns an empty set, so the IP check runs; a
public IP passes it either way) and the history lookup `0x3be6f50` (a row; its arguments are checked). The delegate
runs must leave the state, the profile, active and runtime buffers unchanged; any other indirect call halts.

Observed (`flag.tsv`, 7 rows): every registration returns `0x1a2`, the clone carries the action's byte (`flag=0x0` /
`0x1`, strings copied), and the user's `+0xd0` row value equals the clone's first 0x58 bytes with byte `+0x50` equal to
the action's, inserted in key order (empty ring, between two rows, wrapped ring) or replacing a stale user row whose
byte was the opposite (`flag0_replaces_flagged_row`, `flag1_replaces_clear_row`; the old strings are freed, `dealloc:3;
dealloc:4`). Neighbours' bytes are kept and not read for the user (`flag0_between_flagged_rows`). Then `0x3c34fd0` with
flag word 0 refuses `0x10c` exactly when the action byte was 1 (4 rows) and passes the front checks otherwise; with flag
word 1 it passes in all 7 rows (the `+0x288` flag registration wrote is 0).

Corruption controls, each changing the table (rows changed): clone reads `0x4f` at `0x2cd8558` (7), primitive check
reads `0x48` at `0x469b659` (7), wrapper returns from `0xd8` at `0x3c3ad59` (7), registration moves from `0xa0` at
`0x3c3d878` (7), insert reads `0x48` at `0x3cdd8e8` (5, the miss rows), replace reads `0x48` at `0x3cddbf9` (2, the hit
rows), delegate test inverted at `0x3c3548d` (7), no-lockup skip inverted at `0x3c3518a` (4).

## Implementation and comparison

`src/exchange/src/validator_register.rs`: `StakingModels::register` built the registered profile from its own
`profile` field, so the model had two sources for what the target holds in one byte. It now takes
`disable_delegations` from the request (action byte `+0x50`) and the other fields from `profile`.

`src/exchange/tests/validator_register.rs`: `assert_registration_rows` compares the `+0xd0` flag
(`ValidatorDelegationInfo::profile_disabled`) with the request's flag instead of `false`. The new test
`registration_keeps_the_action_disable_flag_that_later_delegations_meet` registers through `StakingModels` with flag
0 and 1 (initial amount 0, requirement 0, the adapter's profile given the opposite flag), checks the lifecycle profile
and the `+0xd0` flag, then has a second delegator delegate 500 to the new validator: with lockup it is refused `0x10c`
with the ledger rows unchanged (flag 1) or applied (flag 0), as `flag.tsv` shows; without lockup it is applied in both.
`registration_replaces_a_runtime_row_and_clears_its_flag` now also states that the action's clear byte replaces the
stale profile flag. 9/9 tests pass.

`mutants.sh` (output in `offline.log`): review mutant A3 (`profile_disabled: false`), the previous adapter (flag from
its own profile) and a delegate that ignores the no-lockup bit each fail the new test; 3/3 killed.

Not measured: compiled-code comparison, ABI or layout identity; the Rust types are logical views.

## Results and limitations

- Metrics: 7/7 interpreted rows; 8/8 corruption controls change the table; 9/9 exchange `validator_register` tests;
  3/3 model mutants killed. No gate is requested; all `exchange` gates stay false.
- The stored profile's bytes `+0x51..+0x57` are the clone's uninitialized padding (the clone copies byte `+0x50` alone,
  `0x469b540` copies the word); nothing examined here reads them.
- Raw bytes other than 0 and 1 are not examined: the owner tests `!= 0`, the delegate `== 1`, and the action's
  deserializer is not interpreted here.
- Not covered: the tree representation of `+0xd0`, the ring grow path, the jail call, `0x46f3fc0`'s body, and the
  refusals after `0x3c355e1`.
- Next question: none for this byte; the lane continues at `0x4221f40` past `0x4221f9a` (the `0x3f166d0` pointer and
  the store at `0x4222002`).
