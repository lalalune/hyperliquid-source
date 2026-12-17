# RE-008 #3928 staking registration through initial self-delegation

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6ebde10fdca61f13e48ae60c2000924d8e2fab66. Independent Rust in src/node115-staking/src/validator_lifecycle.rs and tests/live_membership.rs.

## Reproduce

Run `bash research/work-items/RE-008-node115-staking-crate-map/live-registration/replay.sh work/reg3` from root with a fresh output directory. Compare comparison.json and first.hex and repeat.hex. offline.log includes compiler and GNU tool versions, input and lock hashes, disassembly, relocation slots, FDEs, builds and offline tests. No captured execution.

## Evidence

ELF VAs. 0x2c778a2..0x2c779da gates the action amount against an exclusive ceiling, disabled flag, native token, self floor and available balance via 0x64e7f08. 0x3c3bbad subtracts the pending amount with a zero floor. 0x2c77a3c via 0x64e7f10 reaches lifecycle 0x3c3d480. After validation at 0x3c3d85f, 0x3c3d911 calls 0x4225b80 on the state. That helper selects +0x10, rejects occupied entries with 0x97 and initializes two zero words on both vacant paths. 0x3c3d96f writes the profile, 0x3c3d9d7 clears the timestamp row flag, 0x3c3f01e gates jailing.

After lifecycle success the registration branch skips a zero amount. Otherwise 0x2c77af1..0x2c77af7 passes the same owner twice. 0x2c6bb5c..0x2c6bb75 selects mode 2 with zero flags through 0x64e7e70. 0x3c35145 resolves history before mode dispatch. Missing history returns 0x9b. The caller forwards errors after the earlier writes. Persistence beyond this frame and any outer rollback remain unknown.

## Implementation and comparison

Previously only a cached initial amount was written. register_live shares the profile checks, uses live configuration, inserts active membership and passes nonzero stake to the existing checked delegation path. Assumes canonical flags, valid maps, current_epoch representing the resolved history key and ordinary returning diagnostics. Tests include pending withdrawals, late failure and retry, unregister, signer replacement, lockup and subsequent history capture.

4,096 cases against a static branch model include 88 late failures and 216 successes. 29 individual instruction corruptions rejected. 97 crate tests and 12 Python checks passed. The Python suite also runs four Rust tests internally. Rechecking live-unregister with the rebuilt library reproduced its comparison.json.

Both release builds yield the same 336-byte insert_active_stake compared to 244 bytes at 0x4225b80. One extent mismatch, no masks or credit. The Rust BTreeMap path has memcmp and rust-alloc VacantEntry relocations. Physical hybrid layout, helper/data identity and the full caller remain unresolved. Next bind the epoch lookup directly to stake history for delegation.
