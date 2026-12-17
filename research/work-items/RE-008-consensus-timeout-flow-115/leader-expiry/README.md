# RE-008 #3926 · Secondary timer expiry and empty proposals

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Consensus, independent MIT Rust. Initial base
`1463c7f517b58be1ccf4e9ed328ddd44200cbafc` after
`c44501c4263073b8654cc2af27a769d0133d10da`. Suite on
`4e0eb1dffa9a20b669c2ef374eb1bb969f7602d1` plus patch.

## Evidence

Change types: non-ui

Proof of change: The previous selector stopped at tag 7 and proposal selection
required an external flag. The new handler takes a ready second timer through
the same proposal guards and ancestry lookup as timeout quorum, then uses the
post-guard flag, round and supplied event time for timed batch selection.
It returns the proposal step and optional unsigned block.

[Static extracts](static.log) use unrebased ELF virtual addresses.
[Replay](replay.log) gives half-open FDE ranges, file offsets and SHA-256.
These are unwind extents. The observed edges are as follows.

* The second timer at outer +0x1748 has enable byte +0x18, hence
  state +0xac0 with state at outer +0xca0. A zero poll clears it at
  0x2cddbd4, sets mask bit 0x40 and emits 2^63+7. Table 0x60433c
  index 6 selects 0x2af7ed9, which emits 2^63+3. After the 12-byte
  clock stores to +0xb9c, table 0x6160e8 index 3 selects 0x2e09adb.
  This arm sets +0x8d1, then calls 0x2e13ea0 with the state pointer.
* Interpreting fields as in the existing round model, a retained TC with a
  newer high QC (+0x868 above +0x750) triggers QC processing at 0x2e14031.
  Round advancement clears both bytes at +0x8d0 and may rearm +0xac0
  for a local proposer. The proposal guards read the round after that call.
* On an empty prefix, exhaustion of the pending scan at 0x2e151eb
  leads to the exact byte comparison at 0x2e1522c. Only 1 takes the
  branch to copy +0xae0 into +0xaf0. See the prior
  [prefix analysis](../../RE-008-node115-hotstuff-vote-and-qc/proposal-prefix-watermark/README.md).
  This connects the timer to permission for an empty proposal.

Test results: [Base plus tests](before.log) fails with E0599. Both
[focused tests](after.log) and all 149 [crate tests](crate.log) pass.
The tests cover an empty proposal, wrong leader, equal watermark,
missing ancestor and QC refresh with a candidate at the ten-second
deadline or one nanosecond late. Replacing
`u8::from(rounds.secondary_timeout_flag)` with `1` in the new handler
[incorrectly advances the watermark](mutant.log) from 250 to 252.

Runtime logs: [check.py](check.py) uses the parent's static interpreter.
Six fresh dispatches with selector start 6 reach the proposal call with
the counter and primary timeout byte preserved. Three in-memory mutations
respectively leave the timer enabled, alias the primary flag or suppress the
secondary store. A separate exhausted-scan fixture checks all 256 flag
values through the watermark write or return edge. Cargo logs retain
test results and failures, omitting build chatter and vendor cfg warnings.

## Reproduce from repository root

```sh
p=research/work-items/RE-008-consensus-timeout-flow-115
d=$p/leader-expiry
c=src/node115-consensus
b=artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=tools python3 -B "$d/check.py" | diff - "$d/replay.log"
objdump -s --start-address=0x604350 --stop-address=0x604358 "$b"
objdump -s --start-address=0x6160f0 --stop-address=0x6160f8 "$b"
while read -r kind start end rest; do
  [ "$kind" = FDE ] || continue
  objdump -dw -Mintel --start-address="$start" --stop-address="$end" "$b"
done < "$d/replay.log"
export CARGO_TARGET_DIR="$PWD/work/w3/target"
cargo +stable test --locked --offline --manifest-path "$c/Cargo.toml" --test timeout_ingress leader_expiry
cargo +stable test --locked --offline --manifest-path "$c/Cargo.toml"
```

The poll result, initial preparation, clock, schedule, stake lookup and
candidate rows are supplied. The interpreter stops at the proposal call
and checks the later flag branch separately. The Rust refresh case tests
ordering on synthetic state without claiming network reachability.
No captured execution, scheduling, signing, transport, compiled comparison,
masks or gate claim. Next trace the unsigned block into the outbound queue.
