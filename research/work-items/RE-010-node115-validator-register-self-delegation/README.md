# RE-010 #3919: validator registration through its first ledger mutation

- Component ID: `exchange` (user admission `l1/src/exchange/impl_user.rs:195:40`), with the staking calls it makes
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `ccea7b919ecec0e87a34d9b3d8814a136cdcacaa` (main when the table was first derived);
  `73b67cbde079272399238018062fa92563e47d31` for the review correction below
- Claim status: observation for the decision table (target bytes interpreted, staking bodies stubbed);
  inference where marked; unresolved items listed at the end
- Scope included: the register arm of the owner `0x2c77640..0x2c77ba5` from its real entry, the allowlist
  search, the front-end checks, the registration call, the tail `0x2c77a42..0x2c77b94` and the whole wrapper
  `0x2c6bad0..0x2c6bbed` up to the self-delegation call. Excluded: the other two action arms, the bodies of
  `0x3c3b8e0`, `0x3c3d480` and `0x3c34fd0` (their returns are scenario inputs), and the drop body `0x2c94f00`.

This follows the first bounded step of #3919: one user-admission path is extended through its real lookup and
operation target into the first complete ledger mutation, with the writes that survive each failure.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-validator-register-self-delegation/verify.py
(cd research/work-items/RE-010-node115-validator-register-self-delegation && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/exchange cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test validator_register
python3 research/work-items/RE-010-node115-validator-register-self-delegation/mutants.py
```

Ubuntu 24.04, Python 3.12.3 (standard library and `tools/x86_115.py`), rustc/cargo 1.95.0. `verify.py --write`
regenerates `vectors.tsv`; without it the derived table must match byte for byte. The binary is never executed.

## Evidence

Static checks in `verify.py`: exact FDE extents `[0x2c77640,0x2c77ba5)` (268 instructions) and
`[0x2c6bad0,0x2c6bbed)` (65 instructions); the owner's nine call sites and the wrapper's two; the
`R_X86_64_RELATIVE` slots `0x64e7f08 -> 0x3c3b8e0`, `0x64e7f10 -> 0x3c3d480`, `0x64e7e70 -> 0x3c34fd0`,
`0x64e7f00 -> 0x3c377b0`, `0x64e4f48 -> 0x3c3f5a0`; and the raw bytes of 14 instructions, including every one a
control patches.

The owner is interpreted from its entry with `rdi` = output, `rsi` = Exchange, `rdx` = user, `rcx` = action.
External calls are recording stubs: balance, registration and delegation return the scenario's value, the
clone `0x2cd8480` marks its buffer, `0x2c94f00` records the 112-byte record it drops, and the `memcmp` import
(`GLOB_DAT 0x64dfb50`) is served with the C library contract. The wrapper is interpreted for real inside the
owner and alone. 41 scenarios; `vectors.tsv` keeps the inputs, the output tag, the written output bytes, word 8,
whether a returned record is the callee's verbatim, and the ordered calls. A record the owner drops at
`0x2c77b7e` (return address `0x2c77b83`) is labelled `discard:<tag>:delegate` when it is the callee's record and
`discard:<tag>:wrapper` when it is the wrapper's own tag-only refusal.

Observed order and failure frontier:

| Step | Address | Result |
| --- | --- | --- |
| `Exchange+0x10e4 == 0`: search the `+0x1060` set (keys at node `+8`, stride 20; length `+0xe6`; edges `+0xe8`) | `0x2c77695`, `0x2c777c6..0x2c7788b` | empty root or miss: `0x98`; hit continues |
| chain byte `+0xb9a == 0` | `0x2c77890` | `0x92` |
| `initial_wei >= 0x0ccccccccccccccc` | `0x2c778ac` | `0x154`, amount at output `+8`; `0x0ccccccccccccccb` passes |
| only when `initial_wei \| Exchange+0x1090 != 0`: action `+0x50` set | `0x2c778c8` | `0x10c` |
| native-token byte `Exchange+0x80 == 0` (`cmpb`, low byte only) | `0x2c77978` | `0x10a` (also for `0x100`; `2` and `0x101` pass) |
| `initial_wei < Exchange+0x1090` | `0x2c7799f` | `0x145` (also for `initial_wei == 0`) |
| balance from slot `0x64e7f08` below `initial_wei` | `0x2c779d5` | `0x10b`; equality passes |
| registration, slot `0x64e7f10` (`rsi = Exchange+0xd88`, `dl` chain, `rcx` the 12 bytes at `+0x60`, `r8` user, `r9` the clone) | `0x2c77a3c` | an error record is copied to the output verbatim (112 bytes) |
| `initial_wei == 0` after success | `0x2c77ade` | `0x1a2`, no wrapper call |
| wrapper: 32-bit `Exchange+0x80 != 1` | `0x2c6baf0` | `0x10a` (values 0, 2 and `0x101` all refuse; on the owner route 2 and `0x101` register, the refusal is dropped and `0x1a2` written with no call to `0x3c34fd0`) |
| wrapper: slot `0x64e7e70` with block `{+0 mode 2, +8 flag 0, +0x10 amount, +0x18 time, +0x24 rdx, +0x38 rcx, +0x4c chain}` | `0x2c6bb5c..0x2c6bb75` | in the owner both addresses are the user |
| wrapper failure | `0x2c77b0c..0x2c77b83` | record dropped by `0x2c94f00`, owner writes `0x1a2` |

The order is observed, not only read from the branches: for every pair of adjacent checks one row fails both
conditions and the earlier check's tag is written: `allowlist_miss_chain_local` `0x98`, `chain_local_wei_bound`
`0x92`, `wei_bound_disabled` `0x154`, `disabled_native_missing` `0x10c`, `native_missing_below_min` `0x10a` and
`below_min_balance_short` `0x145` (the balance slot is not called). A model that runs any adjacent pair the other
way round returns the later tag on that pair's row, and any reordering of the seven checks inverts at least one
adjacent pair.

The success and front-end results write only output bytes 0-1 (word 8 as well for `0x154`), so a failed
self-delegation is indistinguishable from a successful one in the action result. No front-end step writes
state; the pre-built `0x10a` records dropped at `0x2c77996` and `0x2c6bb0a` carry no payload.

Writes that survive, by failure point: any front-end refusal leaves state untouched; the register arm of
`0x3c3d480` refuses (`0x96`, a profile error, `0x97`) only before its first state write
(`RE-010-node115-validator-registration-rows`); a self-delegation error leaves the registration's rows and
whatever `0x3c34fd0` committed before refusing. In the existing `node115-staking` model of `0x3c34fd0`, every
refusal (`0x95`, `0x9b`, `0x10c`, `0x10b`) precedes its first write.

Corruption controls (each must change the table; rows changed in parentheses): allowlist route inverted at
`0x2c776a7` (36), register arm skipping the wrapper at `0x2c77a4e` (12), zero amount reaching the wrapper at
`0x2c77adf` (15), wrapper failure not swallowed at `0x2c77b07` (12), delegation mode 1 at `0x2c6bb60` (12),
native gate against 0 at `0x2c6baf2` (13), flag word 1 at `0x2c6bb6c` (12).

## Implementation and comparison

`src/exchange/src/validator_register.rs` (MIT, independently written) implements the register arm and the wrapper
over a `RegisterStaking` trait with the three staking calls, plus `StakingModels`, which serves them from
`node115-staking` (`ValidatorLifecycleState::register_validator_live` for registration, which creates the `+0x10`
and `+0x288` rows as `0x3c3d480` does, `DelegationState::available_to_delegate` for the balance as `0x3c3b8e0` is
described in `RE-010-node115-exchange-priority`, and `DelegationState::delegate_or_undelegate` with
`Delegate { no_lockup: false }` for the flag word 0).

`src/exchange/tests/validator_register.rs` replays all 41 rows through the module with stubs that answer as the
interpreter's did, and compares tags, written spans, word 8, record origin, wrapper entry and the call sequence
(the payload-free pre-built `0x10a` drops and the comparisons inside the set are excluded). Model-side controls:
propagating instead of dropping the wrapper failure is detected on exactly the four `delegate_err_*` rows and the
two owner rows with native tag 2 and `0x101`, calling the wrapper for a zero amount on the two rows where the
native tag is set, and a mode word of 1 on all 12 rows that reach `0x3c34fd0`. A test-local owner with the
front-end checks in any order and any of four readings of `+0x80` (low byte or 32 bits, against 0 or 1) shows that
the table fixes both: each adjacent swap fails on its two-fault row, and of the 5,040 orders times 4 readings
only the target's order with the low-byte test reproduces every row. `mutants.py` applies seven source mutants
to `validator_register.rs` (low byte `!= 1`, 32-bit `== 0`, and swaps of `0x98`/`0x92`, `0x92`/`0x154`,
`0x10c`/`0x10a`, `0x10a`/`0x145`, `0x145`/`0x10b`); `mutants.log` shows the replay kills all seven.
The merged front end of `ValidatorLifecycleState::register_validator_with_jail_flag` (landed by the staking lane)
returns the interpreted tag on all 32 owner rows whose registration stub succeeds, including those refused before
the call and the two-fault rows.
Composite tests with the real staking models show the rows registration creates, the self-delegation's ledger
writes (liquid balance, the `(user, user)` delegation with lockup `now + 86400` on Mainnet, validator total, active
stake and the per-delegator epoch record), that a dropped `0x9b` refusal leaves the ledger rows unchanged while the
registration and its rows stay, and that registration replaces a `+0x288` row whose flags were set.

Not measured: compiled-code comparison, ABI or layout identity. The Rust types are logical views.

## Results and limitations

- Metrics: 41/41 interpreted rows reproduced; 7/7 binary controls and 3/3 model controls detected;
  20,159/20,159 wrong front-end orders or readings rejected; 7/7 source mutants killed;
  32/32 staking front-end rows agree. No gate is requested; all `exchange` gates stay false.
- Lead for the staking lane (inference, not a correction made here): `register_validator*` stores
  `total_delegated: initial_wei` at registration. In the target the delegated amount reaches staking through
  the wrapper's block after registration returns, and a wrapper failure is swallowed, so a registration whose
  self-delegation fails would keep a zero delegated total natively. `0x3c3d480`'s own register-arm instructions
  never read the clone's `+0x58`; its callees were not examined.
- Registration creates the rows `0x3c34fd0` needs: the `[state+0x10]` row with two zero words (`0x4225b80`), the
  `+0xd0` profile (`0x3cdd700`) and the `+0x288` runtime row `{now, 0xf6401a, 0, 0, flag 0}`, inserted or
  replaced, converting the `+0x288` container between ring and tree on the way
  (`RE-010-node115-validator-registration-rows`). `StakingModels` now creates them through
  `register_validator_live`; the composite tests no longer supply them.
- The front end tests the low byte of `Exchange+0x80`, the wrapper all 32 bits against 1. Observed on rows
  `owner_native_2` and `owner_native_0x101`: such a value registers and skips the self-delegation without calling
  `0x3c34fd0`, and the action still reports `0x1a2`. Whether a value other than 0 or 1 is reachable is unknown.
- Next question: what does `0x3c34fd0` write between `0x3c355e1` and `0x3c35950` before a later refusal such as
  `0x10b`? (Its `0x95`/`0x9b`/`0x10c` refusals precede its first write in the staking model; the register arm of
  `0x3c3d480` writes no `[state+0x110]` row and no delegated total itself.)

## Correction after review (round 1)

The bytes and evidence reviewers found that every refusal row of the first table failed exactly one condition and
that the owner rows used only native tags 0 and 1. The branch order and the low-byte width were therefore read from
the disassembly (`0x2c77978` is `cmpb $0x0,0x80(%rsi)`; branches `0x2c77695`, `0x2c77890`, `0x2c778ac`,
`0x2c778c8`, `0x2c77978`) but neither `vectors.tsv` nor the replay fixed them, and source mutants that swapped
checks or widened the native test survived. The model was right; the evidence was incomplete. Nine owner rows
were added (the six two-fault rows and native tags `0x100`, 2 and `0x101`); the 32 original rows are unchanged.
The new rows, the order enumeration and `mutants.log` now fix the order and the width.

## Correction after review (round 2)

The bytes and evidence reviewers found that a status summary of round 1 said registration writes only the `+0x10`
insert and the `+0xd0` profile, and that this README treated the `+0xd0`/`+0x288` flags as a test premise. The
register arm continues after `0x3cdd700` (`0x3c3d96f`): it builds the `+0x288` value at `rsp+0x1d0`
(`0x3c3d9aa..0x3c3d9d7`), searches `state+0x288` with `0x4555050` (`0x3c3ed7f`) and inserts with `0x454a910`
(`0x3c3ee59`) or replaces with `0x3f1a500` (`0x3c3ef96`), converting the container (`0x3dcf5a0`, `0x387d5c0`), and
only then reaches the jail gate `0x3c3f01e`. `RE-010-node115-validator-registration-rows` interprets these bytes
(20 rows, 6 controls); `StakingModels` creates the rows instead of the tests supplying them, and without them every
post-registration self-delegation of the composite tests is refused `0x95` (that packet's `before.log`). The
decision table of this packet and its 41 rows are unchanged.
