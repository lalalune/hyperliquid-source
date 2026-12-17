# RE-008 #3926 consensus timeout to proposal ancestry

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 7ab5deb68d903bb7235180acc2a1486ffa7a7a61. Independent MIT Rust.

## Reproduce

From repository root using the versions and input hashes in after.log and trace.log

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc
bash "$p/timeout-proposal-ancestry/replay.sh"
for t in proposal-qc-refresh ancestor-batch-exclusion; do
  python3 "$p/$t/trace.py" | diff - "$p/$t/trace.log"
done
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Proof of change: before.log records the new timeout_ingress tests against
c6026c366c781d91fb57c44995542ef15b59d2ab before implementation. Consensus
files unchanged upstream through the base. The previous zero-only test in
voting.rs disagrees with 23 of 98 static branch projections.
Runtime logs: compare.log has committed round, zero-hash round, depth
and Rust result tag. after.log records 66 passing tests and replays.
make verify passed. catalogue-check reported stale shared README.md
on this base. No shared edits.

## Implementation and comparison

trace.log records ELF VAs, FDE hashes, selected raw spans and 27/27
detected instruction mutations. After the sibling proposal-qc-refresh
checks, 0x2e14355 passes state+720 and state+b8 to 0x2e20b00. The hash
comes from QC+48..+67. For zero at entry or after a link, +2d0 and
+2c8 relative to the latter pointer are state+388 and +380. The former
goes via rsp+90 to RAX then RCX. JA at 0x2e2100c and JNE at 0x2e21012
reject both inequalities. We now expose zero_hash_round (default zero).
Its producer and possible constraints relative to committed_round remain
open. This qualifies the zero-only assumption in the parent record.

compare.rs exercises seven unsigned boundary words per field at two
depths. A maximal block round hits the committed boundary directly
when both are maximal. trace.py checks tags against the pinned branch
sequence. These are synthetic static comparisons, without target execution.

On tag 1 the caller repacks 32 bytes starting at rsp+91 including the
last byte at +b0 and calls 0x2e20050 with R8D=5. On tag 0 the tree
moves to rsp+3d0 and a 32-byte match at 0x2e147fc skips the candidate.
The new handler returns those request inputs or exclusion keys. Tests
cover no quorum, watermark rejection, a newer retained QC than the TC QC,
a deeper miss differing from zero only in byte 31 and repeated keys.

## Limits

Synthetic recovery and state inputs. No request dispatch, proposal output,
timestamp encoding, tree ABI, compiled comparison, masks, registration
or full gate. Next resolve the batch selection loop leading to the
conditional proposal watermark write at 0x2e14c28.
