# RE-008 #3928: does the staged-reward distribution body 0x422abf0 match a Rust model?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`rewards.rs`
  `StagedRewardState::distribute_staged_rewards`, new; `tests/distribute_body_115.rs`, new).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `309c0192a0`. No reference source was used.
- Claim status: the FDE extent, entry ABI, call targets, fixture layouts and every result,
  reward row and post-state in `vectors.tsv` are **observations** from interpreting target bytes
  with `tools/x86_115.py`. Field roles are **inferences**: the reserve (`+0x88`/`+0x90`), the
  `+0x228` value as balance plus long-term lockup end (`governance.rs` reads the same map in
  `gov_vote`), the `+0x110` delegator value as `EpochMinStake` (`delegation.rs`), and the
  `+0x208` staged map (`stage_validator_rewards`, 0x3d66500).
- Scope included: the body `0x422abf0..0x422c320` (5,936 B, exact FDE) on its disabled,
  no-history, no-reserve and distribution paths, including the metrics tail. The 13 callees the
  cases reach run on target bytes (list in `emulate.py` `REAL`):
  - history lookup `0x3be6f50` on `+0x48` with the clock at `+0x80`
  - ring searches `0x4554cb0` (`+0xd0`), `0x4554e80` (`+0x110`), `0x4556850` (`+0x228`)
  - the `+0x228` entry and or_insert pair `0x3cd7640`/`0x3f166d0` with the ring insert
    `0x4545d00`, wrap copy `0x4570d70`, ring growth `0x455cd60` (slot `0x64eab98`) and
    `0x43bc3d0` (slot `0x64e6938`)
  - checked stake sum `0x434f290`
  - 56-byte row growth `0x43bbe90` (slot `0x64ea6b8`) and `finish_grow` `0x43bd550`
- Stubs (contracts only): allocator, deallocator, memcmp/memcpy; `Instant::now` `0x5c842e0` and
  `0x5c84210` (a fixed 1.5 s); the wei over/underflow recorder `0x4524e40` (slot `0x64e4ea8`),
  which records `(kind, location)`; the error sink `0x42320d0`, which records the error word;
  the metrics histogram `0x3704070` and observe `0x1547530` (slot `0x64e1010`), which records the
  f64; and `0x3c37ae0`, which records `(state, chain byte, rcx, rows)` and writes a marker
  result. `0x3c37ae0` itself is modelled by `DelegationState::delegate_rewards`
  (`RE-008-node115-staking-crate-map/reward-delegation`).
- Packet-local decoding: `tools/x86_115.py` refuses the 32-bit `cvtsi2sdl 0x30(%rsp)` at
  `0x422be95` (nanoseconds to f64) and the byte-wide `lock cmpxchgb %cl,(%r12)` of the metrics
  mutex at `0x422beea`/`0x422c0e8` (decoder gap `0f b0`). `emulate.py` decodes these from their
  checked target bytes in `LOCAL_ROWS`; the shared tool is not changed.
- Scope excluded:
  - B-tree forms of `+0x208` (dying iterator `0x3905690`), `+0xd0`, `+0x110`, the inner
    delegator maps (`0x37c3960`) and `+0x228`, and ring-to-tree conversion of `+0x228`
  - the metrics registry hit path (non-empty name, existing histogram) and the once/lock slow
    paths `0x64df9f0`, `0x64e01f8`, `0x64e0f38`
  - unwind paths; byte identity

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-reward-distribution-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, run 13 byte-patch controls (~4 s)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test distribute_body_115
sh $p/mutants.sh                    # 10 Rust model mutants must fail that test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` imports the time codec, memcmp/memmove stand-ins and bump allocator of
`../RE-008-i3928-jailing-body-emulation/emulate.py`, which that packet's MANIFEST pins.
`offline.log` holds the output of these commands.

## Evidence

Entry ABI as executed: `rdi` output (32 B), `rsi` context (name pointer and length at +0/+8,
enabled byte at +0x20), `rdx` a four-word block: staking state, pointer to now (chrono date,
secs, nanos), pointer to the chain byte, and a fourth word passed unchanged to `0x3c37ae0` in
`rcx`.

State fixtures, all small-map rings `(cap, buf, head, len)`; staged, profile and inner delegator
rings are wrapped:

| Offset | Contents |
| --- | --- |
| +0x48, +0x68, +0x80 | stake history (0x50-B rows keyed by round), anchor, clock |
| +0x88, +0x90 | reserve `Option<u64>` (tag dword, value) |
| +0xd0 | profiles, 0x70-B rows, commission bps at row +0x48 (profile +0x30) |
| +0x110 | delegations, 0x40-B rows, inner map header at row +0x18 |
| inner | 0x30-B rows: user, then `current`, `epoch_min`, `last_epoch` at +0x18/+0x20/+0x28 |
| +0x208 | staged rewards, 0x20-B rows, amount at +0x18 |
| +0x228 | balances, 0x30-B rows: amount +0x18, lockup end date/secs/nanos +0x20/+0x24/+0x28 (date 0 = none) |

Observed order of checks and writes:

1. Context byte +0x20 clear: result word `0x8000000000000002`, nothing read or written, no
   metric (`0x422ac09`, `0x422ad30`).
2. `0x3be6f50` finds no history round (empty, or every key above the cutoff): the staged map
   is drained and dropped, reserve and balances untouched, result `0x8000000000000001`
   (`0x422ad46`, reset at `0x422bdda`).
3. Reserve `None`: result `0x8000000000000001` and the staged map is left in place
   (`0x422ac69`). History is checked first, so case 2 drains even without a reserve.
4. Otherwise the staged map is taken (`0x422acec`) and, per validator in key order:
   - no profile: the whole amount goes to the remainder (`0x422b0f0`);
   - commission fraction `bps * 1e-4` (`0x459b50`), zero unless `<= 1.01` (`0x4590b8`,
     `0x422b0e0`); raw commission `clamp(fraction * amount)`; the validator's `+0x228` entry is
     created (`0x3cd7640`, `0x3f166d0`) and gains `amount - sat(amount - raw)`; a non-zero raw
     commission pushes row `(raw, validator, validator, 0)` (`0x422b256`). At 10,100 bps the row
     carries 1.01x the staged amount while the balance gains exactly the amount, with an
     impl_wei.rs:6 underflow note;
   - no `+0x110` row, an empty or all-zero delegator map, or an overflowing checked sum
     (`0x434f290`) sends the pool `sat(amount - raw)` to the remainder (`0x422b506`);
   - each delegator's stake is `epoch_min` when `last_epoch` equals the resolved history key,
     else `current` (`0x434f308`, `0x422b70a`). `share = stake / sum`, zero outside `0..=1.01`
     (`0x422b754`, `0x422b76b`); `payout = clamp(share * pool)` with the pool's f64 taken once.
     The user's entry is created and gains `min(payout, pool left)` (`0x422b83e..0x422b871`);
   - lockup (`0x422b9af..0x422b9e1`, date compared signed, then secs and nanos unsigned): if now
     is before the end, half the payout (`shr` at `0x422bac7`) is taken from the reserve,
     saturating at 0, and added to the balance, and the row carries `payout + payout/2`
     (saturating) whatever the reserve paid; if the end has passed or equals now, the lockup
     is cleared to none; zero payouts still clear or keep it;
   - a non-zero row amount pushes `(amount, user, validator, 1)` (`0x422b648`); the pool left
     goes to the remainder (`0x422bbb0`).
5. The remainder is added to the reserve (`0x422bca0`); on overflow error `0xc3` goes to
   `0x42320d0` and the reserve keeps its value.
6. The rows go to `0x3c37ae0` (`0x422bd14`) with the state, the chain byte and the fourth word;
   its 32-byte map becomes the result. Every enabled call (paths 2 to 6) reports its duration to
   the histogram (`0x422c0de`).

Every over/underflow above calls `0x4524e40` with kind 0 and a location: `0x6487460`
(`l1/src/qtys/mod.rs:835`, add, result `u64::MAX`) or `0x6487478`
(`l1/src/qtys/impl_wei.rs:6`, sub, result 0).

There are 51 cases in `vectors.tsv`: 47 distribute (190 reward rows), 3 skip
(`0x8000000000000001`), 1 disabled (`0x8000000000000002`). 744 of the body's 1,188
instructions execute, and all 13 listed callees are entered.

Byte-patch controls (13/13 detected; rows changed):

| Control | Rows changed |
| --- | --- |
| enabled test inverted `0x422ac0e` | 51 |
| reserve gate inverted `0x422ac71` | 48 |
| commission ceiling `jae`->`ja` `0x422b0e4` | 1 |
| commission row unconditional `0x422b1ff` | 45 |
| commission row flag 1 `0x422b28e` | 37 |
| stake selection inverted in `0x434f290` `0x434f30a` | 3 |
| stake selection inverted in the body `0x422b710` | 2 |
| share ceiling inverted `0x422b76c` | 42 |
| lockup date `setl`->`setg` `0x422b9c2` | 2 |
| lockup equal nanos counted active `0x422b9e2` | 3 |
| lockup branch inverted `0x422ba73` | 12 |
| delegator row flag 0 `0x422b686` | 42 |
| remainder replaces the reserve `0x422bc9e` | 43 |

## Implementation and comparison

`StagedRewardState::distribute_staged_rewards` (new, `rewards.rs`) models the body on
`staged_rewards`, `reserve`, `commission_bps`, `delegators` and `balances`
(`StakingBalance { amount, long_term_lockup_until }`). It returns the `RewardDelegation` rows
that `DelegationState::delegate_rewards` consumes, the over/underflow notes in call order and
the reserve-overflow flag. `tests/distribute_body_115.rs` builds the state from each row's
inputs, resolves the epoch with `StakeHistory::resolve` from the rounds, anchor and clock, runs
the model and compares result, rows and post-state (staged map, reserve, balances with lockups,
notes, error). All 51 rows agree. The existing `distribute_validator_staged_reward` is left as
is; its doc now says it is the split alone.

`mutants.sh` makes ten changes to `rewards.rs`, and the test fails on each: epoch selection
inverted, commission ceiling `<`, commission credited raw, payout credit uncapped, lockup
boundary `<=`, full-payout bonus, row without bonus, expired lockup kept, remainder not
returned, staged map kept without history.

## Results and limitations

- 51 emulated cases, 13 callees on target bytes, 13/13 byte controls, 10/10 Rust mutants
  killed. No progress gate is requested and no byte window is added.
- Findings the simplified split did not have: rows carry the raw commission and the bonus-inflated
  payout, not what the balance gained; payout credits are capped by the pool left (2^53+3 pool:
  row 2^53+4, credit 2^53+3); undistributed amounts return to the reserve; the lockup bonus
  draws on the reserve; a missing history round discards the staged rewards.
- Not executed: B-tree forms, map conversions, metrics registry hits, lock slow paths, unwind.
- Of the bodies the staking function inventory lists, `0x3c3c260`, `0x3c3d480` and now
  `0x422abf0` have target-byte runs. `0x3c37ae0` is still a stub here.
- Next question: run `0x3c37ae0` on target bytes over the rows this body produces, so one
  distribution executes through to the delegation writes.
