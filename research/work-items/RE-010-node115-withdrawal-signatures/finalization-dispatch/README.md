# RE-010 #3924 arm 47 and the pending requests shared with arm 41

Action-dispatch, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fc6cc8cc51657beb63e6e87b2c25fe38baf0ba5d.

## Reproduce from the repository root

~~~sh
p=research/work-items/RE-010-node115-withdrawal-signatures/finalization-dispatch
python3 -B "$p/check.py" | diff - "$p/static.log"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test outcome_handlers --test stream_handlers
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: before.log runs the amount_precedes_epoch_lookup test
  alone against the base with that test and its helper added. The amount
  at the exclusive bound escaped to the continuation. It now produces
  Overflow with the original word before consulting the snapshot.
- Runtime logs: static.log records ELF VAs and exact FDE hashes, bytes,
  resolved RELATIVE slots and synthetic offline x86 interpreter results.
  No captured process ran. Case fields are amount, supplied bridge status,
  observed outer tag, active error or zero, bridge call count.
- Test results: after.log and static.log. The Rust test consumes all 16
  frozen results. Two interpreter mutations change the equality boundary
  and the success branch. The separate state assertions cover repeated
  votes at two thirds, modified key and candidate bytes, crossing quorum,
  removal, native date packing and a replay miss.

## Observed handoff and implementation

Slot 0x609fbc selects 0x2bda9cb. The interpreter follows the router arm
through wrapper entry, assumes admission succeeded at 0x2c08422 and
continues to the outer tag store. The 16+4 signer copy is from the
original RDX. R15 retains the adjusted payload. The 0x2c02dd0 body
rejects payload+40 at or above 0xccccccccccccccc with 0x154. Otherwise
the hook verifies payload identity, signer, bridge, history and 12 time
bytes at the 0x64e7a68 call. It supplies a status with no decision.

The existing RE-005-node115-bridge-request-mutation packets
fresh-withdrawal-lookup, active-epoch-finalization and
finalized-withdrawal-ledger-event establish the downstream projections.
The new Rust caller looks up both keys in arm 41's existing candidates,
then passes the validator key and input prefix to bridge's
WithdrawalHandoff::vote_and_finish. Both arms see the same removals.
After a decision, 0x2c02e70 checks the DEX length. MissingDexRoot models
the native panic after writes. The installed sink discards the delta.

## Limits

The interpreter substitutes the bridge slot. Quorum, removal and
timestamp assertions exercise Rust against the prior static findings.
The comparison covers live tags and the amount, excluding inactive error
padding, allocator behavior, DEX fee conversion and cleanup. Logical maps
assume well-formed inputs. No compiler match, normalization, window
registration or gate claimed. Next compare a complete quorum crossing
including the decided sink branch in the interpreter.
