# RE-010 #3919: rows the registration callee 0x3c3d480 writes for the self-delegation

- Component ID: `exchange` (register path of `l1/src/exchange/impl_user.rs:195:40`, owner `0x2c77640`), through
  its staking registration callee `0x3c3d480` (slot `0x64e7f10`)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `2e4afc23a69f19418da98013177fc901291b3fd8` (origin/main when the table was derived)
- Claim status: observation for `rows.tsv` (target bytes interpreted; the stubbed callees are listed below);
  inference where marked
- Scope included: `0x3c3d480` from its real entry along the register variant: the variant test, the `+0xd0`
  length bound, the register arm `0x3c3d83f..0x3c3d9ef`, the `+0x288` container code `0x3c3ec67..0x3c3f04b`, the
  success write `0x3c3e788` and the refusal exits it takes; as real code the `+0x10` insert `0x4225b80` with
  `0x3cca750`, `0x4557ad0`, `0x454d470` and `0x4574800`, and the `+0x288` ring search `0x4555050`, ring insert
  `0x454a910`, wrap copy `0x4575f60` and occupied replace `0x3f1a500`. Excluded: the bodies of `0x3c3a700`
  (profile validation), `0x3cdd700` (`+0xd0` insert), `0x3dcf5a0`, `0x390c0c0`, `0x387d5c0`, `0x3933480` (tree
  conversions), `0x3708660` (tree vacant insert) and `0x3c35a10` (jail); the other action variants.

This answers review round 1 of `RE-010-node115-validator-register-self-delegation`: registration does not stop at
the `+0x10` insert and the `+0xd0` profile. It also inserts or replaces the `+0x288` runtime row with its flag
clear, and the rows it leaves are the ones `0x3c34fd0` requires (`0x95` without `+0x10`, `0x10c` on the flag).
`RE-008-node115-staking-crate-map/registration-clock` reached the same insert from the clock side; this packet
interprets it and binds it to the exchange path.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-validator-registration-rows/verify.py
(cd research/work-items/RE-010-node115-validator-registration-rows && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/exchange cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test validator_register
CARGO_TARGET_DIR=work/target/staking cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml
```

Ubuntu 24.04, Python 3.12.3 (standard library and `tools/x86_115.py`), rustc/cargo 1.95.0. `verify.py --write`
regenerates `rows.tsv`; without it the derived table must match byte for byte (about 7 s). The binary is never
executed.

## Evidence

Static checks in `verify.py`: the exact FDE `[0x3c3d480,0x3c3f412)` (1,517 instructions), the twelve register-arm
call sites (`0x3c3d85f` -> `0x3c3a700`, `0x3c3d911` -> `0x4225b80`, `0x3c3d96f` -> `0x3cdd700`, `0x3c3ec90` ->
`0x3dcf5a0`, `0x3c3ed26` -> `0x390c0c0`, `0x3c3ed7f` -> `0x4555050`, `0x3c3eddf` -> `0x387d5c0`, `0x3c3edf7` ->
`0x3933480`, `0x3c3ee59` -> `0x454a910`, `0x3c3ef96` -> `0x3f1a500`, `0x3c3efef` -> `0x3708660`, `0x3c3f046` ->
`0x3c35a10`), FDE starts for every interpreted or stubbed callee, and the raw bytes of 27 instructions.

The interpreter enters `0x3c3d480` with `rdi` = output, `rsi` = state, `dl` = chain 3, `rcx` = the 12-byte time,
`r8` = user, `r9` = an action clone whose word 0 is nonnegative (register variant, `0x3c3d4dd`); the Once word at
`0x64f01d8` reads complete (0). Stubs check their arguments and answer: `0x3c3a700` writes `0x1a2` and a 0x58-byte
profile (signer at `+0x3c`) or a 112-byte error record; `0x3cdd700` returns no previous profile; the demotion stub
returns the rows in key order in a buffer it owns (capacity one more than the length, its own choice); the
promotion stub returns a well-formed B-tree of the ring's rows; `0x3708660` records the entry and the value. Ring
and tree images are built from the layouts the bytes use: `+0x10` rows of 0x28 bytes (key, 4 bytes, two words at
`+0x18`), `+0x288` ring header `{cap, ptr, head, len}` with 0x30-byte rows, B-tree nodes with keys at `+8` (stride
20), values at `+0xe4` (stride 28, from `0x3f1a508..0x3f1a51a`), a `u16` length at `+0x21a` and edges at `+0x220`.
An existing user row starts as `{0x11,0x22,0x33 | 0x44,0x55,0x66 | flag 1}`.

Observed (`rows.tsv`, 20 rows):

| Step | Address | Result |
| --- | --- | --- |
| `+0xd0` length (`[state+0xe8]`) above `0x3e7` | `0x3c3d5d3` | `0x96`, the clone's first string freed, nothing else (`count_1000_0x96`; 999 passes) |
| profile validation | `0x3c3d85f` | a non-`0x1a2` record is copied to the output and nothing is written (`profile_error_0x135`) |
| `+0x10` insert | `0x3c3d911` -> `0x4225b80` | the user's row with two zero words, other rows kept (`active_with_others`); a present user gives `0x97` and nothing after it runs: no `+0xd0` call, no `+0x288` change, no jail (`active_occupied_0x97`) |
| `+0xd0` profile | `0x3c3d96f` -> `0x3cdd700` | `rsi = state+0xd0`, the user and the validated profile |
| `+0x288` value | `0x3c3d9aa..0x3c3d9d7` | 28 bytes at `rsp+0x1d0`: `now`, then `0xf6401a, 0, 0`, then flag byte 0 at value `+0x18`; copied after the 20-byte key at `0x3c3ee29..0x3c3ee43` |
| tree shape with length `< 0x20` | `0x3c3d9df..0x3c3da28` | `[+0x290]` and `[+0x2a0]` zeroed before `0x3dcf5a0` gets the iterator (front, back, length); the taken map is drained with `0x390c0c0`; the Vec is stored as ring `{cap, ptr, 0, len}` at `0x3c3ed3b..0x3c3ed57` (`tree_3_demote_insert`, `tree_5_demote_hit`, `tree_31_demote_hit`, `tree_empty_root`); length `0x20` stays a tree (`tree_32_*`) |
| ring search | `0x3c3ed7f` -> `0x4555050` | hit: `0x3f1a500` replaces the 28-byte value, flag 1 becomes 0 (`ring_hit_flag_set`, `ring_hit_wrapped`, `ring_64_hit_no_promote`, `tree_5_demote_hit`, `tree_31_demote_hit`) |
| ring miss, length `<= 0x3f` | `0x3c3ee59` -> `0x454a910` | inserted at the search index, rows stay sorted, others kept (`ring_empty`, `ring_between`, `ring_wrapped`, `ring_63_insert`) |
| ring miss, length `> 0x3f` | `0x3c3ed8c..0x3c3edc8` | ring replaced by `{0, 4, 0, 0}`, `0x387d5c0` builds a tree that is stored with the niche, then the tree path inserts (`ring_64_promote`) |
| tree search | `0x3c3eece..0x3c3ef5b` | hit: `0x3f1a500` replaces the node value (`tree_32_hit`); miss: `0x3708660` gets root slot `state+0x290`, the leaf, the index, the key and the value with flag 0 (`tree_32_insert`, `ring_64_promote`) |
| jail gate | `0x3c3f01e` | clone `+0x60` (kept at `rsp+0x20` by `0x3c3d844`) zero: `0x3c35a10(state, chain, signer, &0u32)` after the `+0x288` write; nonzero skips it (`ring_empty_skip_jail`) |
| success | `0x3c3e788` | `0x1a2` |

In every row nothing in the state block `[0, 0x300)` changes outside the `+0x10` and `+0x288` headers (column
`other_state`); writes inside the stubbed callees are not modelled. No instruction of `0x3c3d480` reads the
clone's `+0x58` (the initial amount); `0x3c3a700`, which receives the clone in `r8`, is not examined.

Corruption controls (each must change the table; rows changed in parentheses): flag immediate 1 at `0x3c3d9de`
(17), clock `0xf6401b` at `0x3c3d9c8` (17), demotion bound `0x21` at `0x3c3d9f8` (2), promotion bound `0x40` at
`0x3c3ed94` (1), jail gate inverted at `0x3c3f024` (17), count bound `0x3e6` at `0x3c3d5da` (1).

## Implementation and comparison

`node115-staking` gains `ValidatorLifecycleState::register_validator_live` (MIT, additive): the existing live
registration path without the self-delegation. It creates `DelegationState::active_stakes[owner] = {0, 0}` (the
`+0x10` row, `0x97` when present) and inserts or replaces `DelegationState::validators[owner]` with
`delegations_disabled: false` (the `+0x288` flag), `registered_at: now`, and the profile's disable flag (`+0xd0`).
`register_live_at` now calls it; its behaviour is unchanged. The model's `+0x288` row is split across two structs:
`registered_at` and the flag in `DelegationState`, the second time (`0xf6401a`, 1970-001 in
`registration-clock`) as `last_signer_or_ip_change` in the lifecycle.

`src/exchange/src/validator_register.rs`: `StakingModels::register` uses it, so the composite tests in
`src/exchange/tests/validator_register.rs` no longer supply the `+0x10`/`+0x288` rows as a premise. They check the
rows registration creates, that a dropped `0x9b` refusal leaves the ledger rows (balances, delegations, totals,
per-delegator records) unchanged while the registration rows stay, that an existing `+0x288` row with both flags
set is replaced so the self-delegation succeeds, and that `0x3c34fd0`'s model still refuses `0x95` if the `+0x10`
row is removed afterwards. `before.log`: the same tests against the previous adapter fail 4 of 8, each
self-delegation discarded with `0x95` (149). After the change 8/8 pass; the `node115-staking` suite passes.

Correction (review round 2, evidence reviewer): those tests registered only with the disable byte clear, so the
`+0xd0` flag they were said to check was never set; mutant A3 (`profile_disabled: false`) survived them.
`RE-010-node115-registration-profile-flag` interprets the byte's path from the action into the `+0xd0` row, takes
the flag from the request in `StakingModels::register` and adds the test that kills the mutant.

Not measured: compiled-code comparison, ABI or layout identity; the Rust types are logical views.

## Results and limitations

- Metrics: 20/20 interpreted rows reproduced; 6/6 corruption controls change the table; 8/8 exchange
  `validator_register` tests (4/8 before); no gate requested, all `exchange` gates stay false.
- Inference: with these rows created, the front end's checks (`0x10c` on the disable flag, `0x10b` on the same
  balance) and registration's `+0x10` insert leave `0x9b` as the only early refusal of `0x3c34fd0` a successful
  registration can meet; refusals after `0x3c355e1` are not examined.
- Not covered: the bodies of the stubbed callees (what `0x3c3a700` and `0x3c35a10` write; the tree built by
  `0x387d5c0`; the node split inside `0x3708660`), the grow path of `0x454a910` (every ring here has room), and the
  three padding bytes after the flag, which hold whatever the stack held at `rsp+0x1e9`.
- Next question: what does `0x3c34fd0` write between `0x3c355e1` and `0x3c35950` (hybrid entry `0x3cd7640` at
  `0x3c358ad`, `0x4221f40`'s prefix) before a later refusal such as `0x10b`?
