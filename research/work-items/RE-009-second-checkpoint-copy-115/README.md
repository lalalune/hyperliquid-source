# Prepare the second EvmState copy from the selected historical row

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. The first restore command targets the live DB home. The existing checkpoint plan exposes a boolean for another copy but does not derive its operands. This method supplies those operands to DB-home callers after first-copy success.

The [first copy](../RE-017-first-checkpoint-copy-115/README.md) preserves the historical source pointer in R13 and its length at RSP+0xd8. At 0x44682ef RBP receives the selected row's height at +0x18. On first-copy success the caller stages this number at 0x4468388. Callback 0x44dbed0 delegates to the live-home display 0x1696d50 via a single-field format. The suffix record at 0x434739 appends /checkpoint. Two joins at 0x44683e9 and 0x446845b append the decimal height, then selector 2's EvmState name.

The marker helper at 0x4468482 takes selector 2 and the per-height directory. The [uppercase transform](../RE-009-node115-checkpoint-marker-uppercase/README.md) produces CHECKPOINT_COMPLETE_EVMSTATE. A typed marker resolving to a regular file takes the branch at 0x44684b4 past the copy; this site has no generic-marker fallback. The ordinary unmarked route loads the formatted destination from RSP+0x68/+0x70 and the original source from R13/RSP+0xd8, then calls the [same copy adapter](../RE-009-node115-checkpoint-lifecycle/README.md) with flag 1.

The native marker predicate at 0x1500d20 calls 0x5c9c810 through slot 0x64e0930. The metadata helper passes zero flags to the statx path and falls back to stat64. The regular-file mask at 0x1500dda therefore tests the resolved file type. A link to a regular marker takes the completed branch. Links to absent paths or directories continue to the source check.

The Rust adapter refuses an existing destination entry with AlreadyExists before preparing cp. This prevents the host command from nesting EvmState inside a partial copy on a retry. The lookup covers dangling links at the destination and preserves existing content for recovery. This safeguard applies to the source-built command preparation. Callers should serialize preparation and execution for a checkpoint height.

On ordinary directory inputs the implementation prepares the per-height parent and returns a command for inspection or execution. A Unix fixture runs host cp with separate historical and live roots and checks payload equality and link identity. The test also exercises an absent source, typed marker directory, regular typed marker, generic marker, linked markers and retries with a partially populated destination or dangling destination link. This boundary ends at preparing the second copy. Post-copy sidecar handling, marker publication, shell diagnostics, races and crash recovery remain open.

```sh
python3 -B research/work-items/RE-009-second-checkpoint-copy-115/verify.py
python3 -B research/work-items/RE-009-node115-checkpoint-marker-uppercase/verify.py
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --test checkpoint_backup
```
