# RE-010 #3919: validator registration through its first ledger mutation

- Component ID: `exchange` (user admission `l1/src/exchange/impl_user.rs:195:40`), with the staking calls it makes
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `ccea7b919ecec0e87a34d9b3d8814a136cdcacaa` (main when the table was derived)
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
owner and alone. 32 scenarios; `vectors.tsv` keeps the inputs, the output tag, the written output bytes, word 8,
whether a returned record is the callee's verbatim, and the ordered calls.

Observed order and failure frontier:

| Step | Address | Result |
| --- | --- | --- |
| `Exchange+0x10e4 == 0`: search the `+0x1060` set (keys at node `+8`, stride 20; length `+0xe6`; edges `+0xe8`) | `0x2c77695`, `0x2c777c6..0x2c7788b` | empty root or miss: `0x98`; hit continues |
| chain byte `+0xb9a == 0` | `0x2c77890` | `0x92` |
| `initial_wei >= 0x0ccccccccccccccc` | `0x2c778ac` | `0x154`, amount at output `+8`; `0x0ccccccccccccccb` passes |
| only when `initial_wei \| Exchange+0x1090 != 0`: action `+0x50` set | `0x2c778c8` | `0x10c` |
| native-token byte `Exchange+0x80 == 0` | `0x2c77978` | `0x10a` |
| `initial_wei < Exchange+0x1090` | `0x2c7799f` | `0x145` (also for `initial_wei == 0`) |
| balance from slot `0x64e7f08` below `initial_wei` | `0x2c779d5` | `0x10b`; equality passes |
| registration, slot `0x64e7f10` (`rsi = Exchange+0xd88`, `dl` chain, `rcx` the 12 bytes at `+0x60`, `r8` user, `r9` the clone) | `0x2c77a3c` | an error record is copied to the output verbatim (112 bytes) |
| `initial_wei == 0` after success | `0x2c77ade` | `0x1a2`, no wrapper call |
| wrapper: 32-bit `Exchange+0x80 != 1` | `0x2c6baf0` | `0x10a` (values 0, 2 and `0x101` all refuse) |
| wrapper: slot `0x64e7e70` with block `{+0 mode 2, +8 flag 0, +0x10 amount, +0x18 time, +0x24 rdx, +0x38 rcx, +0x4c chain}` | `0x2c6bb5c..0x2c6bb75` | in the owner both addresses are the user |
| wrapper failure | `0x2c77b0c..0x2c77b83` | record dropped by `0x2c94f00`, owner writes `0x1a2` |

The success and front-end results write only output bytes 0-1 (word 8 as well for `0x154`), so a failed
self-delegation is indistinguishable from a successful one in the action result. No front-end step writes
state; the pre-built `0x10a` records dropped at `0x2c77996` and `0x2c6bb0a` carry no payload.

Writes that survive, by failure point: any front-end refusal leaves state untouched; a registration error leaves
whatever `0x3c3d480` committed before it (not examined here); a self-delegation error leaves the registration and
whatever `0x3c34fd0` committed before refusing. In the existing `node115-staking` model of `0x3c34fd0`, every
refusal (`0x95`, `0x9b`, `0x10c`, `0x10b`) precedes its first write.

Corruption controls (each must change the table; rows changed in parentheses): allowlist route inverted at
`0x2c776a7` (27), register arm skipping the wrapper at `0x2c77a4e` (10), zero amount reaching the wrapper at
`0x2c77adf` (13), wrapper failure not swallowed at `0x2c77b07` (10), delegation mode 1 at `0x2c6bb60` (12),
native gate against 0 at `0x2c6baf2` (13), flag word 1 at `0x2c6bb6c` (12).

## Implementation and comparison

`src/exchange/src/validator_register.rs` (MIT, independently written) implements the register arm and the wrapper
over a `RegisterStaking` trait with the three staking calls, plus `StakingModels`, which serves them from
`node115-staking` (`ValidatorLifecycleState` for registration, `DelegationState::available_to_delegate` for the
balance as `0x3c3b8e0` is described in `RE-010-node115-exchange-priority`, and
`DelegationState::delegate_or_undelegate` with `Delegate { no_lockup: false }` for the flag word 0).

`src/exchange/tests/validator_register.rs` replays all 32 rows through the module with stubs that answer as the
interpreter's did, and compares tags, written spans, word 8, record origin, wrapper entry and the call sequence
(the payload-free `0x10a` drops and the comparisons inside the set are excluded). Model-side controls: dropping
instead of propagating the wrapper failure is detected on exactly the four `delegate_err_*` rows, calling the
wrapper for a zero amount on the two rows where the native tag is set, and a mode word of 1 on all 12 rows that
reach `0x3c34fd0`. The merged front end of `ValidatorLifecycleState::register_validator_with_jail_flag` (landed
by the staking lane) returns the interpreted tag on all 23 owner rows whose registration stub succeeds,
including those refused before the call.
Composite tests with the real staking models show the self-delegation's ledger writes (liquid balance, the
`(user, user)` delegation with lockup `now + 86400` on Mainnet, validator total, active stake and the per-delegator
epoch record) and that a `0x9b` or `0x95` refusal leaves `DelegationState` byte-for-byte unchanged while the
registration stays.

Not measured: compiled-code comparison, ABI or layout identity. The Rust types are logical views.

## Results and limitations

- Metrics: 32/32 interpreted rows reproduced; 7/7 binary controls and 3/3 model controls detected;
  23/23 staking front-end rows agree. No gate is requested; all `exchange` gates stay false.
- Lead for the staking lane (inference, not a correction made here): `register_validator*` stores
  `total_delegated: initial_wei` at registration. In the target the delegated amount reaches staking through
  the wrapper's block after registration returns, and a wrapper failure is swallowed, so a registration whose
  self-delegation fails would keep a zero delegated total natively. `0x3c3d480`'s own register-arm instructions
  never read the clone's `+0x58`; its callees were not examined.
- The two staking structs do not share the rows `0x3c34fd0` needs (`[state+0x10]`, which `0x4225b80`
  inserts with a zero 16-byte value during registration, and the `+0xd0`/`+0x288` flags). `StakingModels` does
  not synthesise them; the composite tests supply them as a stated premise.
- The front end tests the low byte of `Exchange+0x80`, the wrapper all 32 bits against 1. A raw value such as
  2 or `0x101` would register and silently skip the self-delegation; whether such a value is reachable is unknown.
- Next question: does `0x3c3d480`'s register arm write `[state+0x110]` or the delegated total through a callee,
  and does `0x3c34fd0` write anything before its `0x9b` refusal?
