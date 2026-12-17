# RE-008 Node #115 Staking Behavior Emulation & Differential Closure

This packet runs pinned Linux x86-64 node #115 machine code inside the shared
offline x86-64 interpreter tools/x86_115.py (never executing the captured
binary) and differentially checks src/node115-staking against **269** live
emulated vectors across **11 entrypoints (13 live executed #115 FDEs)** plus
**8/8** single-byte instruction-corruption controls:

- **Target binary:** artifacts/node/115/hl-node (Linux x86-64)
- **Target SHA-256:** a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- **Component:** staking (Issue #3928; 11 registered implementation_paths)

## Emulated Node #115 Entry Points (vectors.tsv, 269 vectors)

1. **action_class (0x36c2030, 95 vectors):** All 92 table tags 0x86..=0xe1 plus
   <0x86 boundary tags (0x00, 0x50, 0x85) reading .rodata 0x79dd60.
2. **admit_narrow (0x4d907c0 -> live 0x36c2030 + live 0x36c8430, 13 vectors):**
   All 5 SignerClass arms (ValidatorOnly, ValidatorOrListed across chain 3 and
   other chains, AnySigner, KnownUser direct/agent/unknown 0x5b, Refused 0x81,
   unauthorized validator 0x7f) executing real GOT targets.
3. **is_active_validator (0x36c8430, 6 vectors) & signer_key (0x36ca5b0, 5 vectors):**
   Active/inactive signers, wrapped VecDeque rings, empty/missing epochs
   (0x2b / 0x9b), and duplicate-signer last-wins key resolution.
4. **stake_req_category (0x294ceb0, 40 vectors):** All 4 categories x 4 chains
   reading .rodata 0x602d1c -> 0x457d00/0x457b00/0x457f00, saturating +1 when
   category == target, and checked_mul overflow returning 0xc5.
5. **saturating_stake_sum (0x4351de0, 12 vectors):** l1/src/staking.rs:325
   saturating rollup over empty, normal, wrapped VecDeque rings, exact u64::MAX,
   and saturating overflow inputs.
6. **validate_profile (0x469b540, 38 vectors):** All IPv4 global/private/doc/
   broadcast ranges (including 192.0.0.9/10 allowed), allow_private_ip, name
   0/1/50/51, description 0/1/1000/1001, commission cap 10000 and 100 bps
   increase guard across previous_bps, and exact status precedence (0x12f..0x132,
   0x1a2).
7. **reward_rate (0x3c38360 -> live 0x434f110 checked_sum, 20 vectors):**
   Inverse-sqrt quadratic APR curve (missing round None, supply None/0, stake
   sum overflow, step_millis=0 infinity guard, clamped <0.015^2 share, 1%..200%
   shares, multiple periods) verifying exact IEEE-754 64-bit hex patterns.
8. **free_balance (0x3c3bf50, 9 vectors) & request_withdrawal (0x3c3bbd0 ->
   live 0x3c3bf50, 11 vectors):** Liquid + delegated - pending (saturating_sub),
   ignore_pending, overflow -> None, long-term lockup boundaries (day/secs/nanos
   < until -> 0x141, now >= until clears lock), wei + fee overflow/shortfall ->
   0x142, and enqueue error propagation (0x143).
9. **gov_vote (0x3c33f10, 14 vectors):** Missing proposal (0x114), now == end_time
   allowed vs now > end_time (0x117), already voted (0x115), zero delegation
   (0x116), unlocked 1x vs locked 4x boost, expired lock clearing, and the exact
   2^62 overflow guard (0x3c343cb).
10. **jail_signer (0x3c35a10, 6 vectors):** Unprotected jailing with/without
    jail_until and protected-validator may_jail guard blocking/allowing jailing.

## Byte-Patch Corruption Controls (8/8 Rejected)

emulate.py mutates 8 pinned #115 instruction bytes (0x36c2035, 0x294cf65,
0x469b62b, 0x3c38471, 0x3c3bd51, 0x3c343d6, 0x4d908a7, 0x3c35de6) and verifies
every mutation fails differential checking.

## Differential Rust & Offline Crate Coverage

- src/node115-staking/tests/behavior_emulation_115.rs replays all 269/269 rows
  of vectors.tsv directly against node115_staking.
- Added boundary integration tests to src/node115-staking-weight-comparison and
  src/node115-validator-epoch-ring.
- All 11/11 registered staking crates pass clean empty-CARGO_HOME
  cargo +1.95.0 test --offline --locked with 0 crates.io registry entries.

## Reproduction

    python3 research/work-items/RE-008-node115-staking-behavior-emulation/emulate.py --self-test
    python3 -m unittest tests.test_staking_behavior_emulation_115 -v
