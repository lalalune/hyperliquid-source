# RE-005 #3917 withdrawal quorum crossing and replay

Bridge, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 650cc7ef76f3582ced62921270d62a0e37927f03. Independent MIT Rust.

## Reproduce

At repository root with versions in offline.log

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/finalization-quorum-replay
python3 -B "$q/replay.py"
for flag in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml $flag
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Reproduce before.log with the new test and base machine.rs using
the debug command with `--test finalization_replay`. Workspace prefixes
are stripped. Only reconstructed Rust executes.

## Evidence

Change types: non-ui
Proof of change: Bridge2State::vote_withdrawal_finalized previously finished on any post-vote quorum and returned NoOp on replay. Both failures are in before.log. The corrected caller records already-quorate votes without finishing and returns 0x94 on the removed request.
Test results: Both regression cases pass in both profiles. 45 last-byte instruction corruptions rejected.
Runtime logs: tests.log and offline.log include the Rust suite and static ELF VA anchors, two relocation resolutions, six FDE boundaries, source and target digests.

## Observation and implementation

From 0x2c02e38 the slot resolves to 0x44d7b10. After signer success,
tree and ring misses reach the 0x94 store at 0x44d7d90. Hits call
0x3f0eb10 then 0x368c5b0. The latter saves the first quorum result in
R14D, inserts at 0x368ce2a and branches on R14B. A true first result
or false second result bypasses the decision store. The sentinel maps
to zero at 0x3f0eb56. Only flag one permits removal from +0x80 and
+0xb8 and time insertion at +0x1a0. See sibling finalized-vote-decision
and fresh-finalization-chain for tracker and removal detail.

The fixture shifts from 1/3 to 5/7 before the next vote, repeats it,
then restores equal weights. Only the last transition from 2/3 to 3/3
finishes. Replay supplies a different time and checks the entire state.

## Limits

One voted value per pending key, distinct stable hot addresses standing
in for validator keys, valid amounts and below the outstanding limit.
No native layout, unwind, compiled identity, masks or gate claimed.
Next reconcile the high-level signature tracker with the tag-five
paired store on replacement of an existing signature.
