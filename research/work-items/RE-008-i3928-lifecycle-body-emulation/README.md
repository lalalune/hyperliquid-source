# RE-008 #3928: does the lifecycle body 0x3c3d480 match the Rust change, unregister and register model?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`validator_lifecycle.rs`
  `patch_profile_with_history`, `unregister_validator_with_history`,
  `register_validator_with_jail_flag`; `jailing.rs` `record_jail`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `9ec5f3d02e`. No reference source was used.
- Claim status: the FDE extent, arm dispatch, call targets, fixture layouts and every status and
  post-state in `vectors.tsv` are **observations** from interpreting target bytes with
  `tools/x86_115.py`. Field roles (name, description, commission, IP, signer, disable flag,
  delegation total, time row, retired signers) are **inferences** taken from
  `RE-010-node115-registration-profile-flag`, `RE-010-node115-validator-registration-rows`,
  `RE-008-node115-profile-clock-global-default` and `RE-008-i3928-jailing-body-emulation`. Those
  packets read or ran parts of this function. This packet runs all three arms.
- Scope included: the body `0x3c3d480..0x3c3f412` (8,082 B, exact FDE, slot `0x64e7f10`) on its
  change-profile, unregister and register arms. All 38 callees the cases reach run on target bytes
  (list in `emulate.py` `REAL`), among them:
  - profile wrapper `0x3c3a700` and primitive check `0x469b540` (slot `0x64e9650`)
  - signer-change guard `0x3c377b0` (slot `0x64e7f00`) with its protected-key scan `0x3d3b020`,
    per-key lookup `0x3c3f5a0` (slot `0x64e4f48`) and retired-owner step `0x37c1f00`
  - cooldown deadline `0x3d66200` (slot `0x64e7e88`) with `0x15ed960`, `0x162a9a0`, `0x16290d0`
  - `jail_validator` `0x3c35a10` and the BTreeSet insert `0x370bed0`
  - retirement writer `0x3c36ba0`
  - the ring searches, inserts, removals and wrap copies of the `+0x10`, `+0xd0`, `+0x110`,
    `+0x288` and `+0x1e8` maps, `register_active_validator` `0x4225b80`
- Stubs (contracts only): allocator, reallocator, deallocator, memcpy/memmove/memcmp, and the
  per-chain protected-key accessor `0x46f3fc0` (slot `0x64e5be8`), which returns the case's
  `BTreeSet<Address>` (root, height, len; leaf keys at +0x8, len at +0xe6).
- Scope excluded:
  - chain 3, whose jail path reads the OnceLock at `0x64fdb90` (`0x3c35a2e`); cases use chain 2
  - B-tree forms of `+0xd0`, `+0x288`, `+0x1e8` and `+0x180` above one leaf, and the
    conversions between forms (`0x3712d20`, `0x3903310`, `0x3db1470`, `0x3dcf5a0`, `0x390c0c0`,
    `0x387d5c0`, `0x3933480`, `0x3708660`)
  - the 1,000-validator limit `0x96` at `0x3c3d5d3` (needs 1,000 profile rows)
  - unwind and panic paths; byte identity

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-lifecycle-body-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, run 10 byte-patch controls (~6 s)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test lifecycle_body_115
sh $p/mutants.sh                    # 8 Rust model mutants must fail that test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` imports the time codec, memcmp/memmove stand-ins and bump allocator of
`../RE-008-i3928-jailing-body-emulation/emulate.py`, which that packet's MANIFEST pins.
`offline.log` holds the output of these commands.

## Evidence

Arm dispatch (`0x3c3d4bc..0x3c3d4e7`): the action's first word `w` selects the arm through
`(w + 2^63 + 1) & (w >> 63)`. A string capacity (`w < 2^63`) is register (`0x3c3d5ce`), `2^63` is
change-profile (`0x3c3d4ed`) and `2^63 + 1` is unregister (`0x3c3d61d`).

Entry ABI as executed: `rdi` output (status u16 at +0), `rsi` staking state, `dl` chain, `rcx` now
(chrono date/secs/nanos), `r8` the acting owner, `r9` the action.

Change-profile action (0x68 B), as read at `0x3c3d4f4..0x3c3d56f`:

| Offset | Field |
| --- | --- |
| +0x08, +0x10 | commission `Option<u64>` (tag byte, value) |
| +0x18 | name `Option<String>` (capacity `2^63` = None) |
| +0x30 | description `Option<String>` |
| +0x48, +0x49 | IP `Option<[u8; 4]>` |
| +0x4d | skip-jail byte |
| +0x4e, +0x4f | signer `Option<Address>` |
| +0x63 | disable `Option<bool>` (2 = None) |

State fixtures, all small-map rings `(cap, buf, head, len)`, profile and active rings wrapped
(head 2):

| Offset | Contents |
| --- | --- |
| +0x10 | active map, 0x28-B rows |
| +0x48 | stake history, 0x50-B rows keyed by round |
| +0xd0 | profiles, 0x70-B rows, 0x58-B profile at row +0x18 |
| +0x110 | delegation totals, 0x40-B rows, total at row +0x38 |
| +0x180 | jailed signers, `BTreeSet` leaf |
| +0x1a8 | jailed-until times, 0x20-B rows |
| +0x1e8 | retired signers, 0x38-B rows (round u64 at +0x18, owner at +0x20) |
| +0x288 | time rows, 0x30-B rows (registered at +0x14, last signer/IP change at +0x20, flag +0x2c) |
| +0x340, +0x348, +0x350 | global and per-validator cooldown (f64 seconds), last global change |

Observed order of checks and writes:

- **Change:**
  1. commission above `0xccccccccccccccb` returns `0x154` before the profile lookup
     (`0x3c3d578..0x3c3d5ad`), so an unknown owner gets `0x154` too
  2. a missing profile returns `0x95`
  3. supplied name over 100 B or description over 1,000 B returns `0x158` (`0x3c3e161`,
     `0x3c3e2fc`)
  4. the merged profile goes to the wrapper `0x3c3e884` (mode 1, old commission on the stack),
     which returns its own tags (`0x12f`, `0x130`, `0x131`, `0x132`, `0x133`, `0x134`, `0x137`)
  5. a changed signer calls the guard (`0x3c3e959`); refusal gives `0x155`
  6. only when IP or signer is supplied (`0x3c3e970`): missing time row `0x155` (`0x3c3f063`),
     per-validator deadline `0x135`, global deadline `0x136`. Each deadline is accepted when equal
     to now. Then row +0xc and state +0x350 are set to now (`0x3c3ec32..0x3c3ec5f`)
  7. the profile is replaced (`0x3c3e9bc`)
  8. jail when IP is supplied and +0x4d is 0 (`0x3c3e9d2..0x3c3e9f7`); a guard-blocked jail leaves
     +0x180 unchanged
  9. retirement of the old signer when any of its 20 bytes changed (`0x3c3ea31`, `0x3c3ea49`)
- **Unregister:**
  1. the `+0x110` total is tested first (`0x3c3dacd`, nonzero gives `0x144`, a missing row passes)
  2. then the profile lookup (`0x95`)
  3. removals from `+0x10` (`0x3ce5780`), `+0xd0` (`0x4562050`) and `+0x288` (`0x4562190`), with
     `+0x110` untouched
  4. retirement (`0x3c3e77b`). Cooldowns are not read.
- **Retirement `0x3c36ba0`:** the round is the last key of the `+0x48` history (`0x3c36ccb..0x3c36cfa`),
  or 0 when it is empty (`0x3c36e72`). The signer goes into `+0x180` (`0x370bed0`). The
  `+0x1e8` row is inserted or replaced with (round, owner).
- **Register:** the wrapper runs first, then the duplicate check `0x97` in `0x4225b80`. The
  `+0x288` row is inserted or replaced as (now, 1970-01-01, flag 0). Jail runs when +0x60 is 0
  (`0x3c3f01e`).

There are 87 cases in `vectors.tsv` (59 change, 13 unregister, 15 register). Statuses: `0x1a2`
x49, `0x158` x3, `0x155` x4, `0x154` x2, `0x144` x2, `0x137` x2, `0x136` x1, `0x135` x3,
`0x134` x4, `0x133` x3, `0x132` x4, `0x131` x1, `0x130` x4, `0x12f` x2, `0x97` x1, `0x95` x2.
858 of the body's 1,517 instructions execute, and all 38 listed callees are entered.

Byte-patch controls (each changes the table; 10/10 detected; rows changed):

| Control | Rows changed |
| --- | --- |
| unregister total test inverted `0x3c3dad2` | 12 |
| name guard `0x65`->`0x64` `0x3c3e164` | 1 |
| description guard `0x3e9`->`0x3e8` `0x3c3e2ff` | 1 |
| commission fallback test `0x3c3e7ca` | 33 |
| signer guard result inverted `0x3c3e96b` | 14 |
| IP jail skip byte ignored `0x3c3e9dd` | 5 |
| retirement on unchanged signer `0x3c3ea32` | 31 |
| per-validator deadline `ja`->`jae` `0x3c3ebaf` | 3 |
| global deadline `ja`->`jae` `0x3c3ec2d` | 2 |
| register jail flag `0x3c3f022` | 7 |

## Implementation and comparison

No model change was needed. `src/node115-staking/tests/lifecycle_body_115.rs` builds a
`ValidatorLifecycleState` from each row's inputs. The protected keys go into both
`private_ip_exempt` and `protected_validators`, since the target reads one per-chain set for both.
The test then runs `patch_profile_with_history`, `unregister_validator_with_history` or
`register_validator_with_jail_flag` (chain Testnet, no initial stake). It compares the native tag
and the post-state: profiles, active keys, time rows, last global change, jailed set, jailed-until
times and retired signers with round and owner. All 87 rows agree.

`mutants.sh` makes eight changes to `validator_lifecycle.rs`, and the test fails on each:

- per-validator deadline `>` -> `>=`
- name guard 100 -> 101
- empty-history round 0 -> 1
- IP jail ignores the skip byte
- unregister total `!= 0` -> `> 1`
- signer always treated as changed
- registration clock set to now
- global clock not stored

## Results and limitations

- 87 emulated cases over all three arms, 38 callees on target bytes, 10/10 byte controls, 8/8 Rust
  mutants killed. No progress gate is requested and no byte window is added.
- Not representable in the model and not tested: an owner with a `+0x110` total but no profile.
  The target returns `0x144` before `0x95`; `RegisteredValidator` keeps the total on the profile
  record.
- The `+0x288` flag byte is only checked to stay 0; the model keeps that flag in
  `DelegationState`.
- Not executed: chain 3, B-tree map forms and form conversions, the `0x96` limit, unwind paths.
- Of the bodies the staking function inventory lists, `0x3c3c260` and `0x3c3d480` now have
  target-byte runs on all their arms. Reward distribution `0x422abf0` still has none.
- Next question: run reward distribution `0x422abf0` (5,936 B), or the B-tree forms of `+0xd0`
  and `+0x288` through this body's conversion calls.
