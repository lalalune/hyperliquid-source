# RE-008 #3928: does the jailing body 0x3c3c260 behave as the Rust model says?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`jailing.rs`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `86a4a3b155`. No reference source was used.
- Claim status: the FDE extent, the call targets, the map layouts and every status, payload and
  post-state in `vectors.tsv` are **observations** from interpreting target bytes with
  `tools/x86_115.py`. Names (`ManualUnjail`, `jailed_until`, `last_manual_unjail`, ...) are the
  model's **inferences** from `RE-008-node115-staking-jailing`. Callees replaced by stubs are listed
  below and are **not** covered by this packet.
- Scope included: the body `0x3c3c260..0x3c3cfb1` (3,409 B, exact FDE, `jailing.rs:38`), one of the
  three bodies the issue lists as lacking emulated vectors. Arm 0 (manual unjail) runs with every
  map access on target bytes; arm 1 (self-jail) up to its call; arm 2 (vote-to-jail) through its
  validator-record and exemption gates and through the sort and the stake-weighted median.
- Scope excluded: `0x3c35a10` (jail_validator), the vote tracker `0x368fa30` / `0x3676a30`, the
  vote projection `0x3d6f520`, the weight builder `0x4224b30`, the exempt-key resolver `0x451d7f0`,
  driftsort for 21+ rows (slot `0x64e9470`), the OnceLock initialiser, unwind paths, byte identity,
  and the reward-distribution and lifecycle bodies (`0x422abf0`, `0x3c3d480`).

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-jailing-body-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, run 7 byte-patch controls (~1 s)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test jailing_body_115
sh $p/mutants.sh                    # 3 Rust model mutants must fail that test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`offline.log` holds the output of these commands.

## Evidence

Entry ABI as executed: `rdi` = output (u16 status at +0; for `0xa0` the 12-byte Time at +4),
`rsi` = staking state, `dl` = chain, `rcx` = &now, `r8` = &signer, `r9` = &action (tag byte at +0;
arm 2 target at +1..+21, proposed Time at +0x18..+0x24). Times are chrono `NaiveDateTime`
words (packed `year << 13 | ordinal << 4 | flags` date, seconds, fraction); fixtures are written
in days from CE and encoded the same way as `RE-008-node115-cooldown-deadline-execution`.

Callees run on target bytes (each start is checked to be an exact FDE start):
`0x455a9e0` (ring search of +0x1e8), `0x4552ba0` (ring search), `0x39006d0` (B-tree search of
+0x1b0), `0x3cd6600` (L1Map::entry of +0x1c8), `0x3f1a400`, `0x3f1a470`, `0x3f19e60`, `0x3f1a610`
(entry accessors and inserts), `0x454b7c0` and `0x456f6b0` (VecDeque insert and wrap_copy),
`0x39038f0`, `0x35bac20`, `0x359ff90` (BTreeSet remove), `0x3d66200` with `0x15ed960`,
`0x162a9a0`, `0x16290d0` (300-second deadline, slot `0x64e7e88`, constant at `.rodata 0x458f40`),
`0x4375f50` (insertion sort of `(Option<Time>, u64)` rows). `memcmp`, `memmove`/`memcpy` and
`__rust_dealloc` are Python stand-ins.

Layouts established by execution (a wrong layout makes the run halt or disagree):

| State field | Form | Layout |
| --- | --- | --- |
| +0x1e8 disabled validators | ring (cap word not `i64::MIN`) | 0x38-byte rows, key at +0 (`imul $0x38` at `0x455aa70`) |
| +0x1e8 | B-tree (cap word `i64::MIN`, root +0x1f0) | keys at node+0x168, len u16 at +0x246, edges +0x248 |
| +0x180 jailed validators | BTreeSet (root, height, len) | keys at node+0x8, len u16 at +0xe6 |
| +0x1a8 jailed_until, +0x1c8 last_manual_unjail | ring | 0x20-byte rows: key 20 B, Time at +0x14 |
| +0x1a8 | B-tree (root +0x1b0) | keys +0x8, 12-byte values +0xe4, len u16 +0x16a |
| +0xd0 validator records | ring | 0x70-byte rows; signer compared at row+0x54 (value+0x3c) |

Vectors (`vectors.tsv`, 70 rows, all equal to the Python mirror in `emulate.py` and to the Rust
model through `src/node115-staking/tests/jailing_body_115.rs`):

- `unjail` (43): disabled hit/miss in both forms (`0x99`), not jailed (`0x1a2`, no write), exempt
  signer (removed without reading jailed_until or the cooldown), jailed_until later by a day, a
  second or a nanosecond (`0xa0` with the stored Time as payload), equal or earlier (passes),
  negative years, both map forms; cooldown at 299 s, 300 s - 1 ns, exactly 300 s, 301 s, previous
  day, future, leap-second fractions (`1_500_000_000`), wrapped rings; vacant inserts into the
  middle of a ring and a wrapped ring (ring stays sorted); jailed_until checked before the cooldown.
- `self_jail` (3): status `0x1a2` and one call `0x3c35a10(state, chain, signer, None)` for chains
  0, 3 and 4.
- `vote_gate` (7): a target with no validator record returns `0x1a2` without a vote, and the
  disabled-set lookup at `0x3c3c48c..0x3c3c5d7` does not change that on either form, hit or miss;
  an exempt target gets no vote; otherwise `0x368fa30` receives `(target, Some(voter), proposed
  time)`, also when +0xd0 is in B-tree form.
- `median` (17): ties, exact half (first row whose doubled cumulative stake reaches the total),
  unsorted input, equal times ordered by unsigned weight, zero weights, saturated total, the sign-bit
  exit, negative years, second and nanosecond ordering, 20 rows (the insertion-sort limit).
  A `None` row (date word 0) sorts before every date, including negative years
  (`none_with_negative_year`), so any `None` stops the walk without jailing. This matches the
  model's `weighted_median_jail_until`, which returns `None` if any row is `None`.

Byte-patch controls (each must make the emulation disagree with the mirror, 7/7 detected):
`setg`→`setl` at `0x3c3cdba` (jailed_until compare), `ja`→`jae` at `0x3c3ce86` (cooldown),
status `0x99`→`0x98` at `0x3c3cbf8`, `0xa0`→`0xa1` at `0x3c3ceac`, `jb`→`jbe` at `0x3c3c936`
(median), the `None` dword `0`→`1` at `0x3c3c2a3` (self-jail), `je`→`jne` at `0x3c3c6d5`
(arm 2 exemption).

## Implementation and comparison

No model change was needed: `JailingState::apply_action`, `vote_to_jail` and
`weighted_median_jail_until` in `src/node115-staking/src/jailing.rs` agree with all 70 rows.
`mutants.sh` changes the model three ways (interval 300→299, `until > now`→`>=`, median
`>=`→`>`); the replay test fails on each and passes again on the restored file.

## Results and limitations

- 70 emulated vectors through 3,409 B of `0x3c3c260`; 656 of its 739 instructions executed; 18
  callees entered on target bytes (`emulate.py` fails if a listed one is never entered); 7/7 byte
  controls; 3/3 Rust mutants killed. No progress gate is requested.
- Not executed in the body: the OnceLock initialisation call (`0x3c3c9d8..0x3c3ca2d`), the
  driftsort call (`0x3c3cf47`), inner-node descent of the inline B-tree searches, and the unwind
  landing pads (`0x3c3cf5a..`).
- Stubbed and therefore unverified here: `0x3c35a10`, `0x368fa30`, `0x3676a30`, `0x3d6f520`,
  `0x4224b30`, `0x3be6f50`, `0x451d7f0`, `0x37c8560`, driftsort (21+ rows) and the OnceLock path.
  The vote tracker's quorum and drain (the model's `submit_vote`) are not exercised.
- Next question: run the vote tracker insert `0x368fa30` and drain `0x3676a30` on target bytes
  so the arm 2 vectors cover quorum crossing end to end.
