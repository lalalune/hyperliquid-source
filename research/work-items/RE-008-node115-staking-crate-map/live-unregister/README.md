# RE-008 #3928 staking live unregister

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f483c9df365807b4deff96880aee0da4e542f32b. Independent Rust in src/node115-staking/src/validator_lifecycle.rs and tests/live_membership.rs.

## Reproduce

From root run `bash research/work-items/RE-008-node115-staking-crate-map/live-unregister/replay.sh work/unreg2`.
Compare comparison.json and compiler hex in that fresh output directory. offline.log records toolchain, lock and source hashes, static GNU disassembly, FDEs, relocations and offline test results. No target execution.

## Evidence

ELF VAs. 0x2c77a3c via 0x64e7f10 enters 0x3c3d480. Tree hit 0x3c3d6e3 and ring hit 0x3c3dac9 converge at +0x110 value word +0x20. Nonzero exits 0x144 before +0xd0 lookup (miss 0x95). Successful lookup copies signer +0x3c and calls 0x3ce5780 on +0x10 with the original owner. Ring removal decrements length at 0x3ce59b4. Profile and timestamp removals include 0x3c3e2b9 and 0x3c3e5d7. Retirement 0x3c3e77b precedes 0x1a2. No deletion observed for +0x110 or user records. Map roles inferred from delegation and retirement-expiry. Assume valid maps and returning diagnostics.

## Implementation and comparison

Previously only cached amount and profile state participated. unregister_live uses the live total and drops active and mirrored profile/time membership. The old API remains for detached callers. Test covers delegation through subsequent capture including immutable prior membership.
960 static branch-model cases vary stale cache, missing rows, high totals and history tail. 16 single-byte pin corruptions rejected. 98 Rust and 12 Python tests passed.
Two release builds reproduce the 9-byte removal wrapper and its PLT32-linked 447-byte rust-alloc remove dependency. Both differ from the complete 668-byte 0x3ce5780 FDE. Two alternatives for one window, no masks or credit. See comparison.json. Hybrid container layout, downstream calls, data and whole-action identity remain open. Next connect registration and initial self stake.
