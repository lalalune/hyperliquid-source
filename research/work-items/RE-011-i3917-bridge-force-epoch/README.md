# RE-011 #3917: the bridge side of #115 ForceIncreaseEpoch (action arm 9)

- Component ID: `bridge` (issue #3917, "Behavior and integration": the forced
  epoch change of the joint sequence; the second caller of `0x3688f90`)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `0b1caa0b72` (origin/main)
- Claim status: observation (caller bytes, slot bindings, call chain of the
  weights); interpreted behavior (`0x2399040` run by `tools/x86_115.py`); Rust
  behavior tests in `src/hl-node`
- Scope included: the whole FDE `0x2399040..0x2399249` (mode byte, map clone,
  handler slot, newest epoch, round opening, error drop, result byte) and the
  direct calls that give `0x36c7f70` its weights
  (`0x36ca2b8 -> 0x36c7f70`, `0x36c8159 -> 0x3bcb550`,
  `0x3bcb590 -> 0x3dd9480`, `0x3dd95e1 -> 0x4351de0`).
- Scope excluded: the body of `0x36c93c0` (interpreted in
  `RE-010-node115-force-epoch`, modelled in `src/action-dispatch/src/force_epoch.rs`
  and reused here), the body of `0x3688f90` (`RE-011-i3917-bridge-tracker-start`),
  `0x36c8780` (`RE-011-i3917-bridge-begin-block-round`), the map clones
  `0x24ea0d0`/`0x245deb0` (stubbed), the router and admission before
  `0x2c08dac`. No byte-window or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-force-epoch/verify.py
cd src/hl-node && CARGO_TARGET_DIR=../../work/target-hl \
  cargo +1.95.0 test --offline --locked --test force_epoch
cd src/hl-node && CARGO_TARGET_DIR=../../work/target-hl \
  cargo +1.95.0 test --offline --locked --lib -- force_epoch begin_block_round
cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo +1.95.0 test --offline --locked --test handler_admission force_epoch
```

Python 3 with Capstone; Rust 1.95.0, offline, locked. Static only: the node is
never executed. `--write` regenerates `oracle.tsv`; without it the run fails on
drift. `offline.log` holds the outputs and the mutation runs.

## Evidence (observed in the pinned binary)

`0x2399040` (FDE `0x2399040..0x2399249`), called at `0x2c08dac` for arm 9:

| VA | instruction | meaning |
| --- | --- | --- |
| `0x239905a` | `movzx ebp, byte [rcx+0xb9a]` | the mode byte of the exchange |
| `0x2399063` | `cmp [rsi], rax` / `jno` | ring map: clone `0x24ea0d0`; tree flag: `0x245deb0` or empty |
| `0x23990cc` | `lea r12, [r14+0x3f08]` | the validator store |
| `0x23990ff` | `movzx edx, bpl` | mode in `edx` |
| `0x2399113` | `call [0x64e50e8]` | RELATIVE addend `0x36c93c0`, on the store |
| `0x2399119` | `cmp word [rsp+0x90], 0x1a2` / `jne 0x23991cd` | an error: copy `0x70` bytes to the result, byte `0xf` |
| `0x239912c` | `call [0x64e50f0]` | RELATIVE addend `0x36c8780`, on the store |
| `0x2399132` | `mov bpl, 0xe` | the success byte, set before the round |
| `0x2399135` | `cmp rax, 1` / `jne 0x2399224` | `None`: success, no round |
| `0x239913f` | `add r14, 0xc90` | Bridge2 `+0xf0`, the validator-set signature tracker |
| `0x239914e` | `call 0x3688f90` | `rdx` (the epoch) untouched since the slot returned |
| `0x2399153` | `cmp word [rsp+0x20], 0x1a2` / `je 0x2399224` | `Ok`: no drop |
| `0x23991c6` | `call 0x2c94f00` | drop of the error; the result stays `0xe` |

So arm 9 opens the round of the newest epoch of the history only after
`0x36c93c0` succeeds, the same two calls that the begin block `0x2bdf8f0`
makes after a publication (`0x2bdf977`, `0x2bdf996`).

The weights: `0x36c93c0` calls the quorum `0x36c7f70` at `0x36ca2b8` with the
authenticated keys; `0x36c7f70` takes its `(key, weight)` rows from
`0x3bcb550` (`0x36c8159`), which calls the stake rows `0x3dd9480`
(`0x3bcb590`, FDE `0x3dd9480..0x3dd99d3`), which sum each value's delegations
with `0x4351de0` (`0x3dd95e1`, FDE `0x4351de0..0x4351f56`). The earlier
packet stubbed `0x3bcb550` and left the weight source open; it is the same
saturating delegation sum that `Profile::power` already models for the bridge
quorums.

Interpreted: 10 cases (`oracle.tsv`): handler `Ok` with Some/None newest
epoch and round replies `0x1a2`/`0x9e`, ring, tree and empty-tree maps,
mode bytes 0..3 (checked to reach `edx`), the cloned map and the payload words
`+0x20`/`+0x28` (checked to reach `rcx`), and three refusals whose 0x70-byte
error is copied whole into the result. 6 succeed (`0xe`), 5 open a round, 1
drops a `0x9e`; refusals (`0xf`) never reach `0x36c8780`.
Mutation controls: inverting each of the three branches and changing the
success byte each change the table (4/4 killed).

## Implementation and comparison

- `src/action-dispatch/src/force_epoch.rs`: the body of `apply` becomes the
  public `force_increase_epoch`, generic over a `Signatory` member value (the
  address at value `+0x34` and the weight). `apply` keeps its native-row
  parsing and order of checks (truncation, then the missing selected epoch,
  `0x158`, `0x154`, `0x9c`, then the row count); its 5 handler tests and the
  31 library tests pass unchanged.
- `src/hl-node/src/force_epoch.rs` (new): decodes `ForceIncreaseEpochAction`,
  implements `Signatory` for `Profile` (cold address, `power()`), runs
  `force_increase_epoch` with mode `chain as u8`, and `conclude` follows
  `0x2399119..0x2399224`: an error is the result; otherwise
  `newest_epoch` (`0x36c8780`) and `open_signature_round` (`0x3688f90`), whose
  error is ignored. `0x154` loses its epoch word in `ActionResult`.
- `src/hl-node/src/block_actions.rs`: arm 9 is planned when a validator store
  exists (any signer, weight one as in `0x36c5a80`) and run on the ledgers.
- `src/hl-node/src/l1_validators.rs`: `newest_epoch` is shared with arm 9.
- Tests: `the_end_of_arm_9_replays_the_interpreted_0x2399040` replays all 10
  `oracle.tsv` rows on `conclude`. `tests/force_epoch.rs` runs signed blocks
  through `NodeEngine::apply_block` with the public r = s = 1 signatures of
  `RE-010-node115-force-epoch/vectors.tsv` (testnet mode, epoch 9, nonce 17):
  - before a store, arm 9 is refused as not implemented;
  - block 1 publishes and selects epoch 1 and opens its round; six requests
    are refused with `0x9d` (100 of 310), `0x12e` (parity of the other cold
    key), `0x98` (unknown key), `0x154`, `0x9c` (epoch below next) and `0x9d`
    (a repeated key counts once);
  - after a restart, the next day publishes epoch 2 of a new active set and
    opens its round, but the new set's vote is refused (`0x2b`): epoch 1 stays
    selected;
  - key 1 alone (150 + 60 of 310 delegated, just above two thirds) forces
    epoch 9: snapshot = active set, moment of the previous publication, store
    moment one period later, epoch 9 selected, rounds {1, 2, 9}; the new set
    then credits a deposit in the same block;
  - after a restart the same request is `0x9c`;
  - without a selected snapshot, a request with an unrecoverable signature and
    `u64::MAX` words publishes and selects the next epoch and opens its round.
- Rust mutation controls (`mutants.sh`, output in `offline.log`; run from the repository root): weight by count, weight by the
  first delegation only, no round after success, and the mainnet mode byte
  each fail the block test or the oracle replay.

## Block clock (second commit)

Observed: `0x5a04e40` reads the block time at `[[rdx+0x18]+0x38]` (8 bytes)
and `+0x40` (4 bytes) into `rsp+0x1f8` (`0x5a04e7d..0x5a04e8c`) and passes it
to `0x5483850` (`0x5a04fe9`, its only direct caller), which compares it with
the state clock at `+0x60/+0x64/+0x68` (signed date, then seconds, then
nanos) and, when it is later, moves the old clock to `+0x6c` and copies the
three words as they are (`0x54838b2..0x54838ce`). The validator store keeps
the moment it is given (`0x36cab90`), and arm 9 derives the next one with the
calendar code `0x36c9417..0x36c9527`, which yields the packed date with its
flags (`following_moment`, interpreted in `RE-010-node115-force-epoch`).

Inference: the date word is a chrono packed date, `year << 13 | ordinal << 4 |
flags` (vendored `chrono-0.4.38/src/naive/date/mod.rs:142`), whose flag nibble
is the year's `YearFlags` (common-year bit 8 plus the weekday ending the
previous year, `naive/internals.rs`), never zero. `node115_date_from_ce_days`
(qualified at `0x1628f50` in `RE-014-daycount-date-115`, and used by the
millisecond conversion `0x3d4f490`) gives the same nibble. Not traced: how the
block's time at `+0x38` is built from the consensus block.

Change: `block_actions::clock` now packs the date with
`node115_date_from_ce_days(num_days_from_ce)` (`src/hl-node` gains the
in-repo path dependency `node115-daycount-date`, already in its lock graph).
Buckets and comparisons are unchanged (they ignore the nibble or compare within
a year); the encoded bridge times and validator-store moments now carry it.
Tests: `the_block_clock_packs_the_calendar_flags` (2025-01-01 E `0o11`,
2024-12-31 ordinal 366 GF `0o06`, 2026-03-01 ordinal 60 D `0o12`, values from
the chrono table, not from the function under test), and the force-epoch block
test now compares the store moments exactly (`0o11` for 2025).
`clock-mutant.sh` restores the flagless clock: both tests fail. The full
hl-node suite passes with the change (69 binaries, 0 failed).

## Results and limitations

- Established: what `0x2399040` does around `0x36c93c0` (mode, map and words
  forwarded, round of the newest epoch opened only on success, its error
  dropped, result `0xe`/`0xf`), and the weight source of the force-epoch quorum
  (`0x3bcb550 -> 0x3dd9480 -> 0x4351de0`).
- Not established: the clones `0x24ea0d0`/`0x245deb0` and the tree layout
  beyond the words forwarded; the bodies excluded above; that the hl-node mode
  byte equals Exchange `+0xb9a` for every chain (taken from the begin-block
  publication, which uses the same `chain as u8`).
- Found and fixed in a second commit: the store moment that arm 9 writes
  carries the four low flag bits of the #115 packed date
  (`node115_date_from_ce_days`, 9 for 2025), while the hl-node block clock
  (`block_actions::clock`) packed only year and ordinal, so begin blocks
  published moments with a zero flag nibble. See "Block clock" below.
- No progress gate requested. Next question: run the full joint sequence
  (deposit, withdrawal request, signatures, finalization, pruning) through
  signed `src/hl-node` blocks across both epoch changes (begin block and
  arm 9), against the interpreted vote oracles.
