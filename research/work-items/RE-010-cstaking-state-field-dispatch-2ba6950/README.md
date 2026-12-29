# RE-010 — CStaking state serde field-name dispatcher at `0x2ba6950`

**0/4147 differing bytes** on Linux x86-64 node #115 after placing 2
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 8/4147 bytes before placement.
The contiguous jump-table block at `0x608d08` (`0x608d08` (31 slots, len 3..=33); `0x608d84` (16 slots, len 3 first-byte subtable)) matches
**0/188 differing bytes** across all 47 slots after
placement. The [offline log](offline.log) records 7 passing Rust
tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs) and its jump table(s).
Rust names and types are inferred. The opaque alternative models an indirect
return; this function only writes the two bytes of `Parsed`.

## Behavior and evidence

| Inferred `Field` | Accepted name(s) | Result bytes at +0, +1 |
| --- | --- | --- |
| `Stakes` | `stakes` | 9, 0 |
| `AllowedValidators` | `allowed_validators` | 9, 1 |
| `AllowAllValidators` | `allow_all_validators` | 9, 2 |
| `Broadcasters` | `broadcasters` | 9, 3 |
| `ValidatorToProfile` | `validator_to_profile` | 9, 4 |
| `Delegations` | `delegations` | 9, 5 |
| `Proposals` | `proposals` | 9, 6 |
| `StakesDecayBucketGuard` | `stakes_decay_bucket_guard` | 9, 7 |
| `JailedSigners` | `jailed_signers` | 9, 8 |
| `Jvt` | `jvt` | 9, 9 |
| `JailUntil` | `jail_until` | 9, 10 |
| `SignerToLastManualUnjailTime` | `signer_to_last_manual_unjail_time` | 9, 11 |
| `RetiredSigners` | `retired_signers` | 9, 12 |
| `NativeTokenReserve` | `native_token_reserve` | 9, 13 |
| `StageRewardBucketGuard` | `stage_reward_bucket_guard` | 9, 14 |
| `ValidatorToStagedRewards` | `validator_to_staged_rewards` | 9, 15 |
| `DistributeRewardBucketGuard` | `distribute_reward_bucket_guard` | 9, 16 |
| `UserStates` | `user_states` | 9, 17 |
| `PendingWithdrawals` | `pending_withdrawals` | 9, 18 |
| `SelfDelegationRequirement` | `self_delegation_requirement` | 9, 19 |
| `DisabledValidators` | `disabled_validators` | 9, 20 |
| `DisabledNodeIps` | `disabled_node_ips` | 9, 21 |
| `ValidatorToState` | `validator_to_state` | 9, 22 |
| `Lsc` | `lsc` | 9, 23 |
| `Gms` | `gms` | 9, 24 |
| `Vms` | `vms` | 9, 25 |
| `Ignore` (default) | any other input | 9, 26 |

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x49704` to
`.eh_frame+0xdb70c`. The FDE covers `[0x2ba6950, 0x2ba7983)`,
matching the 24-byte `zR` CIE with empty augmentation (no LSDA, no
`.gcc_except_table`).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | -4 | `0x608d08` |
| `.text.target_fn` +0x33 | `.rodata.target_fn` | 120 | `0x608d08` |
| `.rodata.target_fn` +4i (i = 0..46) | `.text.target_fn` | subtable target + 4i | `0x2ba6950` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2ba6950` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `f88b6f9c67a00410f6a201776401782a5c804aa196d7d130e151f291593d36ad` |
| Target and placed function | `0eecdfd3b0fb4bf2588dde6b595ce56a8cb338a7028a5cc6621181570a097ed8` |
| Target and placed jump table(s) | `1527bf092b7b59fc51a40905ab6e32f4c5b7e193224b53c1615e9cc3d3a50bf6` |

## Offline reproduction

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
