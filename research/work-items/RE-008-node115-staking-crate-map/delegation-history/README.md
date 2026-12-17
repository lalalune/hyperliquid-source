# RE-008 #3928 staking | History key propagation to delegator minima

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 410e1f16da42d8272c4b2f7b8de73d9a62e71b5d. Independent Rust under src/node115-staking in src/delegation.rs, src/validator_lifecycle.rs and tests/live_membership.rs.

## Reproduce

Run `bash research/work-items/RE-008-node115-staking-crate-map/delegation-history/replay.sh work/history-check` at repository root with a fresh output path. Compare comparison.json and both hex files. offline.log records commands' outputs including hashes, versions, ELF extents and static disassembly. Only offline source builds, tests and ELF reads.

## Evidence

ELF VAs. TokenDelegate at 0x2c68cdc and the initial stake path via 0x2c77af7 and 0x2c6bb75 share relative slot 0x64e7e70 pointing to 0x3c34fd0. After active membership (miss 0x95), +0x48 and +0x80 feed 0x3be6f50. See stake-history-cutoff for the predecessor search. Null RAX goes to 0x9b. Otherwise 0x3c35160 loads the key through RAX even if the historical active map is empty.

Both core inputs start at caller RSP+0x90. For mode 2 the key travels via R14, stack +0x88 and +0xd8 into input +0x48. 0x4221fb5 saves it at +0xb8. 0x4222570 compares it to record +0x10 before saving the old current amount to +8 on change. Other modes use RCX at 0x3c352c2, stack +0xe8, input +0x58 and callee stack +0x88. 0x422199d..0x42219cd takes the smaller of the old minimum and remaining amount on equality, or writes the remaining amount and new epoch on mismatch.

## Implementation and comparison

Previously a detached current_epoch was mandatory. The three _at entry points now accept borrowed history with its own clock, retaining detached callers. No fallback on lookup failure or write to the detached field. The registration test covers late miss, zero stake and key zero. The differential driver checks 1,536 cases against an independent linear cutoff model, covering both stores, four raw modes, missing membership, stale epoch, rollover and unchanged error state. 568 successes, 200 missing histories, 768 unknown validators. 35 corrupted instruction pins rejected. 98 Rust tests and 16 Python checks passed, with four Rust tests repeated inside Python.

Both release builds of delegate_or_undelegate_at give 4,930 bytes against the complete 2,622-byte FDE 0x3c34fd0..0x3c35a0e. comparison.json records the body hashes and unplaced object relocations including the actual Rust resolve call at relocation offset 0xe1. No masks, placement or identity credit. Valid sorted histories and ordinary balances assumed. Physical map layout, diagnostic effects and outer rollback unresolved. No gate requested. Next check the runtime validator row when mode 2 skips profile checks.
