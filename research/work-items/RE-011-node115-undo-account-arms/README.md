# RE-011: Execute the account arms of the node #115 journal undo dispatcher 0x5be3400

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: origin/main
  `43e2f2a989f2c1230946065795ee5f8f543964cc`. The variant
  and field names of `Entry` are those of revm's `JournalEntry` (MIT, see
  [RE-011-node115-sstore-journaled-db](../RE-011-node115-sstore-journaled-db/README.md)).
  The earlier statement that no upstream source was used is withdrawn.
- Claim status: **observation** for every address, instruction, jump-table
  entry, relocation and panic Location below (re-derived by `verify.py`).
  **Reconstruction compared with executed #115 code** (interpreted by
  `tools/x86_115.py` with stubbed callees) for the account arms of tags 0, 1,
  3, 4, 5, 6, 7 and 11. **Inference** for the variant and status-bit names
  (revm-style labels; nothing depends on them) and for the record writer's
  value domains (mode byte 0..=2, a bool at `+0x15`).
- Scope included: the dispatch of `0x5be3400` (FDE `0x5be3400..0x5be3b49`,
  jump table `0x942248`), its account lookup `0x5be2230` (real code), the
  arms of tags 0, 1, 3, 4, 5, 6, 7 and 11 with every panic edge, and the
  release of the code reference by tag 11. Excluded: tag 10 (transient
  storage, owned by `RE-011-node115-transient-rollback-branches`), the slow
  drop `0x5bde820` itself (stubbed), tags 2, 8 and 9 (executed by
  `RE-011-node115-sstore-journaled-db`), the revert loop `0x29710e0`, which
  journal writer produces each record, dense or growing account maps.

## Prior work and what is new

`RE-011-node115-sstore-journaled-db` executed only tags 2, 8 and 9 (94 of the
416 dispatcher instructions) and asked which other arms a revert reaches. The
maintainer's `RE-011-node115-transient-rollback-branches` packets
(`paired-undo-i3918`, `account-undo-i3918`) read tags 0, 1, 3 and 4 statically
("no captured execution or emulation") into
`src/node115-transient-rollback-branches` (`rehash::reserve::frame::revert_account`),
which returns `Unsupported` for 5, 6, 7 and 11. `RE-021-journal-account-ops-115`
executed the writers that push tags 2, 4, 7 and 0xb (transfer `0x4322860`,
create checkpoint `0x43234e0`, set-code `0x4323110`, which stores the hash at
bucket `+0x60`, i.e. value `+0x48`) and asked for the per-entry revert behind
GOT `0x64e6d68`; that slot relocates to `0x5be3400`. New here: all eight account
arms executed on 1,600 cases, a Rust model of all of them in
`src/node115-sstore-journaled`, and a replay of the same executed vectors
through the maintainer's model.

## Reproduce

From the repository root (Linux x86-64, Python 3.12.3, Capstone 5.0.7,
cargo 1.95.0; the node is never executed):

    python3 research/work-items/RE-011-node115-undo-account-arms/verify.py            # ~10 s
    python3 research/work-items/RE-011-node115-undo-account-arms/emulate.py --check   # ~3 s
    (cd src/node115-sstore-journaled && cargo +1.95.0 test --offline --locked && cargo +1.95.0 test --offline --locked --release)
    cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-011-node115-undo-account-arms/crosscheck/Cargo.toml
    python3 research/work-items/RE-011-node115-undo-account-arms/mutation_controls.py --check   # ~4 min
    sha256sum -c research/work-items/RE-011-node115-undo-account-arms/MANIFEST.sha256

`emulate.py` without `--check` rewrites
`src/node115-sstore-journaled/tests/emulated-undo-accounts.txt` (9,910 lines,
SHA-256 `4b1a32db88e40b1cc4df715ef6a9641fcec47f7c187ce9d1b74df8b8fa036d9b`)
deterministically. It imports the account-map images, hash and seed of
`RE-011-node115-sstore-journaled-db/emulate.py`. `mutation_controls.py` builds
copies under `work/` only.

## Evidence

Jump table `0x942248` (12 relative dwords): tag 0 `0x5be3427`, 1 `0x5be365e`,
2 `0x5be358e`, 3 `0x5be35dc`, 4 `0x5be34be`, 5 `0x5be36bf`, 6 `0x5be36f1`, 7
`0x5be361d`, 8 `0x5be3915`, 9 `0x5be3536`, 10 `0x5be372b`, 11 `0x5be3458`.
Each arm copies the 20-byte address from the record and calls `0x5be2230`
(map at `rsi`), which returns the account value (bucket `+0x18`) or null.
Account fields written: balance `+0x28` (four little-endian limbs), code hash
`+0x48`, nonce `+0x68`, code reference `+0x70`, status `+0x8c`.

| Tag | Record fields | Effect (executed) | Missing account |
| --- | --- | --- | --- |
| 0 | address `+0x01` | status `\|= 0x10` (`0x5be344c`) | `entry.rs:319:41` |
| 1 | mode `+0x01`, address `+0x02`, target `+0x16`, amount `+0x30` | mode 0: status `&= 0xbd` (`0x5be397e`), 1: `&= 0xbf` (`0x5be36b8`), else unchanged; balance += amount (`add`/`adc`, `0x5be3986`); if target != address (20-byte compare, `0x5be39b9`/`0x5be39be`) target balance -= amount (`sub`/`sbb`, `0x5be39d4`) | address `334:55`; target `352:57`, after the first write |
| 3 | address, previous balance `+0x18` | balance = previous (`0x5be3602..0x5be3613`) | `360:55` |
| 4 | from `+0x01`, to `+0x15`, amount `+0x30` | from balance += amount (`0x5be3505`), then `to` is looked up even when equal (no compare) and debited (`0x5be3523` -> `0x5be39d4`) | from `365:49`; to `367:45` (`0x5be3529`), after the first write |
| 5 | address, previous nonce `+0x18` | nonce = previous (`0x5be36d0`, `0x5be36e8`) | `374:41` |
| 6 | address | nonce = nonce - 1, saturating at 0 (`cmp rcx, 1; adc rcx, -1`, `0x5be371a`) | `377:58` |
| 7 | address, byte `+0x15` | status `&= byte ^ 0x7f` (`0x5be3646`): clears 0x80, and 0x01 when the byte is 1; nonce = 0 (`0x5be3651`) | `384:60` |
| 11 | address | code hash = keccak256("") from `0x4585a0` (`0x5be3489`, `0x5be347e`); `lock dec` of the reference count at `[+0x70]` (`0x5be34a3`), slow drop `0x5bde820` (GOT `0x64e4fa8`) with the field's address when it reaches 0 (`0x5be34ac`); field = 0 (`0x5be34b2`) | `431:51` |

All Locations name
`/home/ubuntu/hl/code_Mainnet/z_vendor/revm-context-interface/src/journaled_state/entry.rs`
(records `0x64bf6b8`, `0x64bf6d0`, `0x64bf6e8`, `0x64bf718`, `0x64bf730`,
`0x64bf748`, `0x64bf760`, `0x64bf778`, `0x64bf790`, `0x64bf808`); every panic
calls `0x1680c10` through GOT `0x64df830`. The flag argument (`cl`) is read by
tag 2 only; the third argument (`rdx`) by tag 10 only (`0x5be376f`: null
returns without a write).

## Implementation and comparison

`src/node115-sstore-journaled/lib.rs` (MIT, no dependencies): `Account` gains
`balance`, `nonce`, `code_hash` and `code` (`Option<Arc<Vec<u8>>>`, only
presence and count modeled); `Entry` gains `AccountWarmed`,
`AccountDestroyed`, `BalanceChange`, `BalanceTransfer`, `NonceChange`,
`NonceBump`, `AccountCreated` and `CodeChange`; `RevertFault` gains
`MissingTarget`; `revert_entry` implements every arm above, keeping the first
write when the second lookup of tag 1 or 4 fails. Existing tests needed only
`..Account::default()` in three literals.

`tests/undo_accounts.rs` replays every case: the accounts the target's map held
(status, balance, nonce, code hash, code reference with its native count N as
an `Arc` with N strong references), the record, then the outcome (ok or the
panic Location, mapped from the model's fault) and every account after the
arm. For a released reference the remaining count must equal the target's
and the value must be dropped exactly when the target called the slow drop.

`crosscheck/` (a separate crate with a path dependency) replays the same file
through the maintainer's `revert_account`: tags 0, 1, 3 and 4 must give the
executed status byte, balances and failing lookup; 5, 6, 7 and 11 must be
reported unsupported.

## Executed-code validation

- Real code: `0x5be3400` and `0x5be2230`. Stubs, arguments checked: panic entry
  (Location decoded), slow drop (`rdi` = the account's `+0x70`; only for a
  count reaching 0). Memory: hashbrown account maps (empty singleton, roomy,
  full and tombstoned tables of 0..3 accounts from 11 addresses including
  one-byte near misses and `0x...03`), every account byte outside the modeled
  fields and every record byte outside the arm's fields random; balances and
  amounts from a pool with 0, 1, 2^64-1, 2^255 and 2^256-1; nonces 0, 1,
  2^64-1, 7 and a random value; code reference counts 0 (none), 1, 2, 3, 7.
- Generator checks: the heap may change only in the fields the arm is stated to
  write (table above, plus the reference count for tag 11); the map itself is
  unchanged; the slow drop runs exactly for a count reaching 0.
- Outcomes (1,600 cases, 200 per tag): tag 0 ok 155 / `319:41` 45; tag 1 ok 104
  / `334:55` 61 / `352:57` 35; tag 3 ok 148 / `360:55` 52; tag 4 ok 101 /
  `365:49` 66 / `367:45` 33; tag 5 ok 131 / `374:41` 69; tag 6 ok 147 / `377:58`
  53; tag 7 ok 126 / `384:60` 74; tag 11 ok 126 / `431:51` 74.
- Instructions executed: `0x5be3400` 205/416 here; with the tags 2, 8 and 9 runs
  of `RE-011-node115-sstore-journaled-db` 278/416 (it was 94/416). Not
  executed: 138 instructions in `0x5be372b..0x5be3915`,
  `0x5be39f6..0x5be3a33` and `0x5be3ae9..0x5be3b49`, i.e. the tag 10 arm with
  its lookup, removal and insertion continuations and the unwind pad.
  `0x5be2230` 66/70 here (70/70 in the base packet).
- Code-byte controls (11, in `emulate.py`): tag 0 bit, tag 11 hash source and
  reference store, tag 4 add, tag 3 half order, tag 7 mask and nonce, tag 1
  mode-1 mask and identity branch, tag 5 source offset, tag 6 saturation. Each
  changes the vectors, and `mutation_controls.py` shows the unchanged crate
  fails on each.

## Results and limitations

`verify.py`: 2/2 FDEs, 63/63 instructions, 12/12 table entries, 3/3
relocations, 10/10 Locations, keccak256("") literal, 85/85 corruption
controls rejected; vectors regenerated identically; 11/11 code-byte controls
change them; dispatcher union 278/416. Rust: 1,600/1,600 executed cases match
the model on its first run (debug and release, 19/19 crate tests). Cross-check:
the maintainer's static-reading model matches all 800 executed tag 0, 1, 3 and
4 cases (status, balances, failing lookup) and reports the 800 others
unsupported. `mutations.json`: 14/14 rule mutations of the new arms (tag 0
bit, tag 1 masks, mode 2, identity test, tag 4 second lookup and its fault,
limb carry, tag 3 limb order, tag 5 value, tag 6 saturation, tag 7 flag and
nonce, tag 11 hash and reference) and 11/11 code-byte controls fail the
crate; the cross-check fails on the 5 controls that change tags 0, 1, 3 and 4
and passes the 6 others, whose tags its model reports unsupported.

- Tag 10 is not executed; its transient map belongs to the transient packets.
- The slow drop's own effects (freeing) are not executed; only its call and
  argument are.
- Records are synthetic: which writer produces each tag, and whether the
  record bytes outside the arm's fields carry meaning, are not established.
  Mode bytes above 2 and flag bytes other than 0/1 at `+0x15` are not tried.
- Maps hold at most three accounts and never need a second probe group (the
  base packet covers dense probes of `0x5be2230`).
- No component gate is requested.

Next question: with which transient context does `0x29710e0` call
`0x5be3400`, and do the tag 10 arm and its continuations `0x5be3340`,
`0x5be1e70` and `0x5be1fd0` agree with `src/node115-transient-rollback-branches`
when executed over a real transient map?
