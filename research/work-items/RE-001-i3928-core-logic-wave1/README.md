# RE-001-i3928-core-logic-wave1 — Node #115 Staking Core Business-Logic Byte Matches (Wave 1)

- **Issue**: #3928 (`Node #115 acceptance: Staking and validator lifecycle (staking)`)
- **Component**: `staking`
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)` (offline, `--locked`, `#![forbid(unsafe_code)]`, zero byte transplantation)
- **Gates**: `staking.identity` remains `false` (Wave 1 advances first-party business-logic byte identity by +4 unmatched `.eh_frame` `.text` FDEs / +1,727 B; full component closure remains in progress).

## Summary of Matched First-Party `.text` FDEs

| # | Function | Target VA Range | Size (B) | Raw-Equal B | Reloc B | Non-Reloc Diffs | Relocation-Qualified | Build Profile |
|---|---|---|---:|---:|---:|---:|---|---|
| 1 | `validator_profile_validate` | `0x469b540..0x469b725` | 485 | 477 (98.35%) | 8 (2 rels) | 0 | `true` | Cargo 2-crate ThinLTO (`opt-level=3`, `overflow-checks=yes`, `lto=thin`, `tikv-jemallocator = "=0.6.0"`) |
| 2 | `admission_signer_check` | `0x4d907c0..0x4d909a3` | 483 | 436 (90.27%) | 48 (12 rels) | 0 | `true` | `rustc +1.95.0` 2-crate (`opt-level=3`, `overflow-checks=yes`, `relocation-model=pic`) |
| 3 | `deleg_get_user_state` | `0x2c68e80..0x2c69032` | 434 | 402 (92.63%) | 32 (8 rels) | 0 | `true` | `rustc +1.95.0` 2-crate (`opt-level=3`, `overflow-checks=yes`, `relocation-model=pic`) |
| 4 | `withdrawal_queue_drain` | `0x3c3b790..0x3c3b8d5` | 325 | 316 (97.23%) | 12 (3 rels) | 0 | `true` | `rustc +1.95.0` single-crate (`opt-level=3`, `overflow-checks=yes`, `relocation-model=pic`) |
| **Total** | **4 unmatched `.eh_frame` FDEs** | — | **1,727** | **1,631 (94.44%)** | **100 (25 rels)** | **0** | **4/4 (`true`)** | All `#![forbid(unsafe_code)]`, offline |

## Binary-Backed Observations & Established Semantics

1. **`validator_profile_validate` (`0x469b540..0x469b725`, `485 B`)**:
   - Validates `ValidatorProfile` (`name: String`, `description: String`, `commission_bps: u64`, `node_ip: Ipv4Addr`, trailing fields) against `allow_private_ip: bool` and `prev_commission_bps: Option<u64>`.
   - Enforces global IPv4 check via cross-crate `base::is_global_ipv4(profile.node_ip)` (emitting the cross-crate ThinLTO `match (is_global_ipv4, allow_private_ip)` guard), `1 <= name.len() <= 50` (`0x130`), `1 <= description.len() <= 1000` (`0x131`), `commission_bps <= 10_000`, and `!(commission_bps > prev_commission_bps.unwrap_or(10_000) && commission_bps > 100)` (`0x132`).
   - Returns `Result<ValidatorProfile, StakingErr>` with `Ok` discriminant `0x1a2`; error drop path deallocates both owned `String` buffers via `_rjem_sdallocx` (`tikv-jemallocator = "=0.6.0"`).

2. **`admission_signer_check` (`0x4d907c0..0x4d909a3`, `483 B`)**:
   - Classifies incoming action via `action_signer_class` into 4-variant niche-packed `SignerClass { Validator(bool), ResolveSigner, AnyUser, Disallowed }` (4-entry jump table `{0,1}->0, 2->1, 3->2, 4->3`).
   - For `Validator(allow_list)`, queries `is_valid_signer(&ex.c_staking, user)` (`ex + 0x3f08`); if false and `allow_list` is true, initializes and searches chain-selected `LazyLock<Allowlist>` (`ex.chain == 3` at `ex + 0xb9a` selects mainnet vs non-mainnet allowlist).
   - Returns `Result<[u8; 20], StakingErr>` (`#[repr(u16)]`, 112 B, align 16, `Ok` payload at `+0x02`, `UnauthorizedSigner = 0x7f`, `DisallowedAction = 0x81`, `Ok = 0x1a2`).

3. **`deleg_get_user_state` (`0x2c68e80..0x2c69032`, `434 B`)**:
   - Looks up `user: &[u8; 20]` in `ex.user_states: L1Map<[u8; 20], UserState>` at `Exchange + 0x4b68` (`UserState` = 32 B) via `Small(VecDeque)` binary search or `Large(BTreeMap)` search, falling back to `LazyLock<UserState>` `EMPTY_USER_STATE`.

4. **`withdrawal_queue_drain` (`0x3c3b790..0x3c3b8d5`, `325 B`)**:
   - Splits `CStaking.queue: L1Map<u64, Vec<[u64; 4]>>` at `this + 0x248` via `l1_split_off(&mut this.queue, cutoff)`, swaps in the remaining map via `std::mem::replace`, flattens ready entries while updating `this + 0x268` and collecting into `Vec`, then drains the collected entries while updating `this + 0x228`.

## Verification & Negative Controls

Run offline from repository root:
```bash
python3 research/work-items/RE-001-i3928-core-logic-wave1/verify.py --self-test --rebuild
python3 -m unittest -v tests/test_staking_i3928_core_logic_wave1_115.py
(cd research/work-items/RE-001-i3928-core-logic-wave1 && sha256sum -c MANIFEST.sha256)
```

Negative/corruption controls verified in `verify.py --self-test` (all 6 must reject):
1. `non_reloc_1byte_flip` — 1-byte flip at a non-relocation byte fails `relocation_qualified`.
2. `target_va_shift_plus1` — +1 byte target VA shift fails `relocation_qualified`.
3. `target_va_shift_minus1` — -1 byte target VA shift fails `relocation_qualified`.
4. `dropped_relocation_entry` — omitting a relocation entry fails `relocation_qualified`.
5. `out_of_bounds_relocation` — out-of-bounds relocation raises `ValueError`.
6. `admission_dropped_reloc` — dropping a relocation on `admission_signer_check` fails `relocation_qualified`.

## Remaining Gaps

- All 4 windows are `relocation_qualified=true` (`0` non-relocation diffs), with 25 relocation sites (100 masked bytes) pending concrete target-symbol placement closure in a subsequent relocation-placement packet.
- Remaining unmatched `staking` core business-logic FDEs and full component relocation/call/data/unwind closure continue in subsequent waves.
