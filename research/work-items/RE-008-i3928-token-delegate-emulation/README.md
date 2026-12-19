# RE-008 #3928: does the TokenDelegate front end 0x2c68bb0 match `handle_token_delegate_at` when run on #115 bytes?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`delegation.rs`
  `DelegationState::handle_token_delegate_at`; **model change**: chain Local panics on the
  self-undelegation path). New test `tests/token_delegate_front_115.rs`.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `a9b5a57ccc` (lane base). No reference source was used.
- Claim status: the FDE extents, exchange offsets, slot targets, the chain -> static table and every
  status and post-state in `vectors.tsv` are **observations** from interpreting target bytes with
  `tools/x86_115.py`. That the three statics hold per-chain protected validator sets, and that
  `+0x1090` is the self-delegation requirement, are **inferences** (the model's existing names). The
  contents of the sets are **fixtures**: the lazy initialisers are not run.
- Scope included: `0x2c68bb0..0x2c68e80` (exact FDE, 160 instructions, all executed) with `0x2c94f00`
  (drop of the preset `0x10a` record), `0x3c3a0b0` (slot `0x64e7e78`), `0x46f40b0` (slot `0x64e7e80`) and
  `0x46f3fc0` (slot `0x64e5be8`), the set search `0x243c970`, the deadline `0x3d66200` (slot `0x64e7e88`)
  and, through slot `0x64e7e70`, `0x3c34fd0` with every callee of `RE-008-i3928-undelegate-emulation`;
  ring and B-tree state maps.
- Stubs (contracts only): those of `RE-008-i3928-undelegate-emulation`; `0x1680e80` (slot `0x64df6b8`,
  never returns) raises and records the first line of its `&str`. Fixture: each lazy static's state
  word (`0x64fdb68`, `0x64fdb88`, `0x64fdba8`) is 0, so the accessors return the static without running
  the initialiser, and the set header (root, height) is the case's.
- Scope excluded: the initialisers of the protected sets (their real contents), action decoding before
  `0x2c68bb0`, unwind paths, byte identity.

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-token-delegate-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, 6 byte-patch controls (~1 min)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test token_delegate_front_115
sh $p/mutants.sh                    # 6 Rust model mutants must fail that test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` imports `../RE-008-i3928-undelegate-emulation/emulate.py` (and through it the B-tree and
ring delegation, distribution and jailing-body packets), pinned by its MANIFEST. `offline.log` holds
the output of these commands.

## Evidence

Entry ABI as executed: `rdi` status record, `rsi` exchange, `rdx` user, `rcx` validator, `r8` amount,
`r9b` raw undelegate byte. Exchange fields read: now `+0x60` (12 B), native-token word `+0x80`
(`cmpl $0x1` at `0x2c68bd1`), chain byte `+0xb9a`, staking state `+0xd88` (passed to `0x3c34fd0` and
`0x3c3a0b0`), requirement `+0x1090`.

Observed order:

1. word `+0x80` != 1: `0x10a` (before the amount: `zero_amount_token_missing`); amount 0: `0x33`.
2. raw 0: mode 2 with `+8 = 0` (delegate with lockup); raw >= 2: mode 1 with `+8 = raw`; raw 1 and user
   != validator: mode 0 with minimum 0; raw 1 and user == validator (`0x2c68c01..0x2c68c2e`):
   - registration time from the validator's `+0x288` row (value `+0`, `0x3c3a1e1..0x3c3a1ef`); no row:
     `0x95` returned before anything else (`self_unregistered`, also for chain 0);
   - the chain's set (`0x46f40b0`: chain 3 -> `0x64fdb90`; others through the jump table `0x7d92d4` of
     `0x46f3fc0`: 1 -> `0x64fdb50`, 2 -> `0x64fdb70`, 0 -> arm `0x46f401e`, which calls `0x1680e80` with
     the 27-byte `&str` at `0x7de6a6` (its first line reads `invalid chain`) and does not return);
   - listed in the set (`0x243c970`): minimum = `[exchange+0x1090]`, whatever the age;
   - else deadline = registration + 31,557,600.0 s (`0x459058`, `0x3d66200`); minimum 0 when the deadline
     is before now (date `setl` signed at `0x2c68e4e`, seconds `setb`, nanoseconds `jb` at `0x2c68e68`;
     equal keeps the requirement), else `[exchange+0x1090]`. A registration near the date maximum
     clamps (`self_registration_far_future`), a negative-year registration has passed.
3. Each chain reads only its own static (`protected_chainN_setM`: `0x145` exactly when N == M).
4. `[exchange+0x1090]` is `[state+0x308]` (`0xd88 + 0x308`): the requirement checked here and the
   threshold below which `0x3c34fd0` sets the runtime disable flag are one field. After the year a
   validator that drops below it is disabled (`self_old_day_after`: `runtime=61:1`).

49 cases (43 ring, 6 B-tree). Statuses: `0x1a2` x25, `0x145` x12, `0x95` x4, `0x10a` x3, `0x10e` x2,
`0x10c` x1, `0x33` x1, panic x1. Every `tree_*` row equals its ring case.

Byte-patch controls (6/6 detected; rows changed): token word 1 -> 2 `0x2c68bd3` (47), raw compare
1 -> 2 `0x2c68bfe` (19), unchecked mode 1 -> 2 `0x2c68c56` (2), deadline date `setl` -> `setb` `0x2c68e4f`
(1), deadline nanoseconds `jb` -> `jae` `0x2c68e69` (2), set membership ignored `0x2c68db9` (5).

## Implementation and comparison

Model change (`delegation.rs`): in `handle_token_delegate_at`, raw 1 with user == validator and chain
`Local` now panics after the validator lookup, as `0x46f3fc0` does for chain byte 0. Before it, the model
returned the requirement or 0 (`local_chain_no_panic` in `mutants.sh` reverts it and fails the test).

`tests/token_delegate_front_115.rs` builds the state as `undelegate_body_115.rs` does. It sets both
`self_delegation_requirement` and `min_self_delegation_for_delegations` from the one field, sets
`permanent_self_delegation_validators` from the case's set for its chain and `registered_at` from the
`+0x288` rows, and runs `handle_token_delegate_at` under `catch_unwind`. A panic must leave the state
unchanged, as the target writes nothing before it. It compares the status (or `panic:<message>`) and the
post-state. All 49 rows agree. No row has qty reports. `mutants.sh` kills 6/6: Local without panic,
inclusive deadline, set ignored, raw >= 2 checked, self rule skipped, year shortened by a second.

Whole crate, `action-dispatch` (337 tests) and `exchange` (271 tests) pass with the change.

## Results and limitations

- 49 emulated cases, the front end fully executed (160/160 instructions), 7 added callees entered, 6/6
  byte controls, 6/6 Rust mutants killed, 49/49 rows match after the model change. No progress gate is
  requested and no byte window is added.
- Findings: chain 0 self-undelegation panics; requirement and disable threshold share one field; the
  protected set is per chain.
- Not established: the protected sets' real contents (their initialisers `0x6493680`/`0x64936a8` were
  not run). The meaning of the 27-byte panic `&str` beyond its first line is also not established.
- Next question: run the protected-set initialisers (`0x64df9f0` with closure data `0x6493680`) on target
  bytes to recover the per-chain validator lists.
