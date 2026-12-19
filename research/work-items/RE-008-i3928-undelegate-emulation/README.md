# RE-008 #3928: do the undelegate modes of 0x3c34fd0 match `delegate_or_undelegate_at` when run on #115 bytes?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`delegation.rs`
  `DelegationState::delegate_or_undelegate_at`, `undelegate_core`, `sub_active_stake`,
  `maybe_disable_after_self_undelegate`; unchanged). New test `tests/undelegate_body_115.rs`.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `a9b5a57ccc` (lane base). No reference source was used.
- Claim status: FDE extents, argument-block layout, call targets, demotion thresholds and every status,
  post-state and container shape in `vectors.tsv` are **observations** from interpreting target bytes
  with `tools/x86_115.py`. Field roles (`+0x10` active stakes, `+0xf0` user delegations, `+0x110`
  validator delegators, `+0x228` balances, `+0x288` runtime rows, `[state+0x308]`) are **inferences**
  carried from `RE-008-i3928-reward-delegation-emulation` and the packets it cites.
- Scope included: `0x3c34fd0..0x3c35a0e` (exact FDE) entered directly with its 0x50-byte argument
  block in mode 0 (checked undelegate), modes 1, 3 and `u64::MAX` (unchecked), and mode 2 with the
  lockup bit clear (the user delegate path; earlier packets ran mode 2 with the bit set only);
  `0x4221510..0x4221a8e` (undelegate body), `0x42258d0..0x4225a2c` (active-stake sub), the
  self-undelegation disable tail `0x3c35377..0x3c35875`, and every callee reached, over ring maps and
  over B-tree `+0x10`, `+0xd0`, `+0xf0` and inner, `+0x110` and inner, `+0x268`, `+0x288`. The 23 callees
  this packet adds are in `emulate.py` `REAL` (each start checked against its exact FDE; all entered):
  inner record `or_insert_with` `0x3f18e50`, the four removes `0x3ce5a20`, `0x3ce53d0`, `0x3ce4c60`,
  `0x3ce8a30` and their drops `0x42318d0`, `0x42341e0`, gets `0x3cc6990`/`0x3cc6020`, `+0x288` tree search
  `0x3903d90`, and the B-tree search/remove/underflow chain (`0x3712370`, `0x35bce90`, `0x359eb10`,
  `0x39019f0`, `0x35b7980`, `0x359e040`, `0x39017d0`, `0x3530560`, `0x3712480`, `0x35b7c80`, `0x35a6010`).
- Stubs (contracts only): those of `RE-008-i3928-reward-delegation-btree-emulation` (allocator,
  deallocator, memcmp/memmove, qty recorder `0x4524e40` recording `(kind, location)`). Packet-local
  decoding: none.
- Scope excluded: the `TokenDelegate` front end `0x2c68bb0` (it chooses the mode and the minimum; not
  run here), B-tree `+0x228`
  in the undelegate path, unwind paths, byte identity.

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-undelegate-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, twin check, 14 byte-patch controls (~4 min)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test undelegate_body_115
sh $p/mutants.sh                    # 10 Rust model mutants must fail that test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` imports `../RE-008-i3928-reward-delegation-btree-emulation/emulate.py` (state builder in
either container form, post-state reader, harness; it imports the ring delegation, distribution and
jailing-body packets), pinned by its MANIFEST. `offline.log` holds the output of these commands.

## Evidence

Argument block (as `0x3c37ae0` fills it at `0x3c38178..0x3c381da` and `0x3c34fd0` reads it at
`0x3c34fe9..0x3c35040`): mode `+0` (u64), `+8` u64 (mode 0: minimum self-delegation, passed to
`0x4221510` as `[rdx+8]` and compared at `0x4221901`; mode 2: bit 0 is the lockup bypass, `testb $0x1`
at `0x3c3517c`), amount `+0x10`, now `+0x18` (12 B), user `+0x24`, validator `+0x38`, chain byte `+0x4c`.
`rdi` is the 0x70-byte status record, `rsi` the staking state.

Observed order for any mode other than 2 (`cmpq $0x2,%r12` at `0x3c35168`):

1. `+0x10` search (`0x95` if missing), history lookup `0x3be6f50` (`0x9b` if no round). Profiles
   (`+0xd0`) and runtime rows (`+0x288`) are **not** consulted: profile- and runtime-disabled
   validators can be undelegated from (`u0_profile_disabled`, `u0_runtime_disabled`), pending
   withdrawals are ignored.
2. `+0x228` entry `0x3cd7640` (`0x3c352a0`) before `0x4221510`; the balance is only written on success
   (`or_insert` `0x3f166d0` at `0x42217cc`).
3. `0x4221510`: `+0xf0` row of the user (`0x10d` if missing), inner entry `0x3cc7c40` (`0x10d` if
   vacant), amount above the row (`0x10d`); then, only when mode == 0 (`cmpq $0x0` at `0x42217b7`):
   locked-until after now (`0x10e`; date `setg` signed at `0x42218c1`, seconds `seta`, nanoseconds
   `jbe` at `0x42218df`: equal is allowed) and remaining below the minimum (`0x145`, `jae` at
   `0x4221906`: equal is allowed). Refusals store only the u16 tag (`movw %si,(%rbp)` at `0x4221a27` is
   the only store to the record).
4. Commit: balance `or_insert` and credit (carry: report `add`, `u64::MAX`, `0x4221a59`); a zero row is
   removed (`0x3ce5a20`) and an emptied user row too (`0x3ce53d0`); `+0x110` row `or_insert_default`
   (`0x3f14a50`) and total `-=` (borrow: report `sub`, 0); record `or_insert_with` (`0x3f18e50`) and
   current `-=` (borrow: report `sub`, 0); same epoch: `epoch_min = min`, else `last_epoch = epoch`,
   `epoch_min = current`; a zero record is removed (`0x3ce4c60`), and an emptied validator row too
   (`0x3ce8a30`, the total is dropped with it). A missing record or validator row nets to no change
   beyond the reports (`u0_record_missing`, `u0_validator_row_missing`).
5. `0x42258d0`: current `-=` saturating (report `sub`), `epoch_min = min(epoch_min, current)`.
6. user == validator (`0x3c35377..0x3c353a5`): with a `+0x288` row, the runtime flag (value `+0x18`) is
   set when the self-delegation row is gone or below `[state+0x308]` (`jae` at `0x3c35869`: equal keeps
   it). No `+0x288` row: nothing is set. A refused call sets nothing.

Mode 2 with the lockup bit clear: a disabled profile refuses (`0x10c`), a missing profile row does not,
the runtime flag refuses; new and existing rows get now + the chain lockup (Testnet 120 s, Mainnet 1 d,
Local 7 d); `+8 = 0x100` delegates with lockup (bit 0 only), `+8 = 3` without.

Container forms: each of the four removes demotes a B-tree left with fewer than 32 rows to a ring
(`cmpq $0x20` at `0x3ce55e8`, `0x3ce8c54`, `0x3ce5a66`, `0x3ce4ca8`), as the entries `0x3cce6e0`,
`0x3cc7c40`, `0x3ccd210` do before inserting; the inner delegation entry demotes even when the call is
then refused (`tree_u0_insufficient`, `tree_u0_no_inner_row`: `dlg_inner=ring`). The `edge_*` cases hold
exactly 32 rows so only the removes' own thresholds apply. Every `large_tree_*`, `outer_tree_*`,
`edge_tree_*` and `edge_inner_tree_*` row equals its ring twin in status and post-state (17 twins), and
every `tree_*` row equals its ring case.

117 cases: 65 ring, 18 small trees, 16 large (33 filler rows in each touched inner map), 10 outer (large
outer maps, single-row inner maps), 8 edge. Statuses: `0x1a2` x92, `0x10d` x10, `0x10e` x6, `0x145` x4,
`0x10c` x3, `0x95` x1, `0x9b` x1. Instructions executed by this table: `0x3c34fd0` 501 of 547,
`0x4221510` 313 of 326, `0x42258d0` 94 of 96.

Byte-patch controls (14/14 detected; rows changed): mode 2 compare -> 3 `0x3c3516b` (15), checked mode
0 -> 1 `0x42217bc` (12), lockup date signed -> unsigned `0x42218c2` (1), nanoseconds `jbe` -> `jb`
`0x42218df` (1), minimum `jae` -> `ja` `0x4221907` (31), disable threshold `jae` -> `ja` `0x3c3586a` (1),
disable value 1 -> 0 `0x3c35874` (15), record epoch test inverted `0x42219a2` (26), zero delegation row
kept `0x4221817` (34), active `cmovb` -> `cmova` `0x4225a18` (81), the four remove demotion thresholds
32 -> 0 `0x3ce55eb` (7), `0x3ce8c57` (1), `0x3ce5a69` (1), `0x3ce4cab` (2).

## Implementation and comparison

No model change was needed. `tests/undelegate_body_115.rs` builds a `DelegationState` from each row's
inputs (one `ValidatorDelegationInfo` per `+0x288` row; a missing `+0xd0` row reads as an enabled
profile), maps the block mode (2: `Delegate { no_lockup: +8 & 1 }`, 0: `Undelegate { min_self_delegation:
+8 }`, any other value: `UncheckedUndelegate`), calls `delegate_or_undelegate_at` with the history and
clock, and compares the status tag and the post-state: active stakes, balances (lockups carried),
`+0xf0` delegations, `+0x110` totals and records, runtime flags. The `shapes` column is target-only.
Not compared: the qty saturation reports (`notes`) of six cases the test lists by name (the model
saturates the same values but keeps no report count); the test requires those rows to carry notes and
every other row to carry none. All 117 rows agree.

`mutants.sh` makes ten changes to `delegation.rs` and the test fails on each: lockup inclusive, minimum
inclusive, record epoch inverted, record minimum overwritten, active minimum not lowered, disable
threshold inclusive, disable for any user, zero row kept, credit overwrites the balance, unchecked mode
enforcing the lockup.

## Results and limitations

- 117 emulated cases, 23 added callees entered, 14/14 byte controls, 17 tree/ring twins identical,
  10/10 Rust mutants killed, 117/117 rows match the landed model. No progress gate is requested and no
  byte window is added.
- Finding: the undelegate path checks neither profile nor runtime flags; the checked mode is exactly
  mode 0; refusal records carry the tag only (the model's `LockupActive { locked_until }` and
  `SelfDelegationInsufficient { remaining, required }` payloads have no counterpart in the record);
  the removes demote small trees like the entries do.
- Not executed: unwind paths, B-tree `+0x228` here, the `TokenDelegate` front end on target bytes.
- Next question: run `0x2c68bb0` on target bytes over these states so the mode, the minimum (the
  1-Julian-year self-delegation rule through `0x64e7e88`) and this body execute together.
