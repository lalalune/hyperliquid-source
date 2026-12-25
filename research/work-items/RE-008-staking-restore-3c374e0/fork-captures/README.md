# RE-008 #3928 · Which rows does a hard fork force into staking history?

Staking, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 34ccd3c1710a702a8fac7f240031bce4dc86430c. Independent MIT Rust in
src/node115-staking/src/snapshot/history.rs and tests/fork_captures.rs.
The existing end-block tick would skip both writes inside their intervals
and could expire retired keys. before.log shows the missing operation.

## Replay

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e), existing lockfile. Use make fde-index if absent.

```sh
q=research/work-items/RE-008-staking-restore-3c374e0/fork-captures
python3 "$q/check.py" | diff - "$q/static.log"
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test fork_captures --test restore_membership --test jailed_history --test live_membership --test register_validator_emulation_115
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test fork_captures --test restore_membership --release
(cd research/work-items/RE-008-i3928-register-validator-emulation-115 && sha256sum -c MANIFEST.sha256)
```

## Observation and interpretation

static.log contains complete linear disassembly and SHA-256 of three FDEs
(ELF VA minus 0x1000 for text file offsets). On the successful load path
the version increment at 0x3c128ec precedes these operations. See
RE-010-i3929-stake-epochs for hard-fork caller identification.

1. At 0x3c12910 the state round (+0x30) goes to +0xdf0, staking +0x68.
   0x3c12923 calls 0x420b9c0 with staking (+0xd88) and that round.
   It upserts at staking +0x48 and trims against +0x78.
2. The call ending at 0x3c12931 uses RIP+0x28d25d7. The unique
   R_X86_64_RELATIVE at slot 0x64e4f08 (record file offset 0x145368)
   points to 0x3c374e0. See ../live-membership for its successful
   cleanup. No retirement age comparison intervenes.
3. The round reload feeds +0xef8 (staking +0x170) and 0x420b900
   receives +0xed8 (staking +0x150). Its +0x30 source is the cleaned
   jail set. It upserts even an empty set, then pops until length
   is at most capacity (+0x48). Neither capture consults its interval.

## Results and limits

All five single-bit controls rejected (two anchor displacements, jail
call, retention branch and restore addend). tests.log records 12 debug
and four release passes including same-round overwrite, unequal capacities,
zero retention, stale versus retired membership, old-row isolation and a
lagged clock below the new anchor. After the 63 registration/retirement
vectors passed, only the history.rs digest in that packet was refreshed
(replay.log). No target execution, masks, new compiled match or gate claim.
The jail anchor is caller-owned to preserve the existing tracker API.
State decoding, other fork effects, cache failure and native layout remain
outside this projection. Next trace how retained jail rows are selected
after the anchor changes.

make catalogue-check reported stale research/catalogue/components.json
on this base (catalogue.log). No generated files were edited.
