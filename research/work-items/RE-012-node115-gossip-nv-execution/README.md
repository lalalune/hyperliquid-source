# RE-012 | How do execution updates reach the non-validator stream?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with the local changes
identified by [source and test hashes](validation.txt). This question joins
the [block forwarder](../RE-012-node115-gossip-nv-worker/README.md) to its
execution worker and the [two proposer histories](../RE-008-proposer-selection-115/PROOF.md).
Intended files are peer_sync.rs, peer_sync/execution.rs, nv_stream.rs and
nv_execution.rs in node-runtime, plus gossip.rs, gossip_batch/worker.rs
and gossip_execution.rs in hl-node.

## What the target stores

The constructor at 0x5a81ed0 increments the Arc from +0xf0. Its first
optional-name launch at 0x5a81fa5 captures the receiver and that Arc in
a 96-byte future. The second tail call at 0x5a82036 retains the same Arc.
The two vtables at 0x64b9188 and 0x64b91a8 point at the execution and
forwarding polls through +0x18. The 31-byte names or two null pointers
are recorded for both choices. The execution poll's Location at 0x64b91c8
is node/src/nv_stream.rs line 183 column 93.

The poll at 0x5a820d0 makes a second queue probe after registering the
waker. Pending preserves all three resume tags. A closed channel drops
the receiver and releases the execution Arc. A delivered row decrements
both counts before locking at 0x5a823c1. While locked it reads these
three parts of the 176-byte message, measured from RSP+0x28.

| Message offset | Callee or instruction | Shared data relative to Arc +0x18 |
| --- | --- | --- |
| +0 / +8 / +16 | 0x5acfd40, 32-byte rows | +0x28, jailed validator sets |
| +24 / +32 / +40 | 0x5ad0110, 64-byte rows | +0, stake snapshots |
| +0x90 | 0x5a823f2..0x5a82400 | +0x60, unsigned maximum execution round |

Both histories update even if the incoming execution round is smaller.
The two bases at +0x20 and +0x48 and the warning counter at +0x68 are
unchanged by the merge. The unlock at 0x5a82408 precedes row disposal
at 0x5a82418. The outer poll returns to the same receive loop.

For occupied keys, the clone source is the **existing** snapshot and the
copy is discarded. For vacant keys it is the incoming snapshot and the
copy is inserted at the unsigned sorted position. Thus the first row for
a round wins even within one message. At 0x5acffed and 0x5ad053e each
helper trims after processing the entire vector, even an empty one.
The ring arms advance the head and the tree arms descend the leftmost
edges. The loops stop at 30. The Rust reconstruction keeps logical order
in two BTreeMaps, converting only the live portion of a supplied stake ring.
It avoids the discarded clone on duplicate entries.

## Provider and worker tests

[Replay](replay.py) reads actual target instructions. Queue states,
waker registration, named submission, copy and memmove, nested payload
clone and drop, diagnostics and initialized cooperative TLS are modeled.
All outer history searches, inserts, ring shifts, head movement, lock
ordering and execution comparisons on the ordinary paths are interpreted.
No competing thread is modeled. The [verifier](verify.py) pins the three
resume tables, FDE hashes and boundaries, slots, launch order and
[records](records.json). Values in storage are opaque tokens for nested
sets and maps, with a separate token for validator membership.

* 461 schedules include 1,356 updates and 483 returns of Pending.
  The [41 retained schedules](cases.jsonl) give initial histories,
  ordered updates, physical head, empty-probe count, expected state after
  each release and read results. The runtime test checks the states at
  the next receive, including lock availability. The NV delay test now
  releases the waiter using a real execution update.
* 7,691 calls to 0x595c3a0 and 0x595e5c0 exercise the histories after
  delivery. An absent first result skips the second probe. The first
  lookup uses its own base but both warning checks use the stake base.
  The application adapter borrows these same histories for consensus
  admission. It checks 369 queries against the retained results using
  singleton values, plus a wrapped weighted map, missing-history counts
  and warning wraparound. The existing loopback worker test now uses the
  shared execution verifier. Native schedule arithmetic beyond the two
  lookups retains the scope of the referenced proposer packet.
* Separate depth-one trees exercise 64 occupied and 68 vacant insertions,
  including separator keys, ordinary leaves and minimum removal. The
  verifier stops at collection into a ring with 31 remaining entries.
  Six more cases reach the opposite conversion on a vacant insertion
  into a 64-entry ring. Actual conversion, allocation, node splitting,
  rebalancing and destruction of nested objects are outside these checks.
* Fourteen one-byte changes in the instruction reader alter task names,
  counter comparisons, retention thresholds, query boundaries, lookback
  or warning counts. Raw comparisons are in records.json.

The submitter, queue and executor remain caller boundaries. This packet
makes no claim for the producer of full messages, physical Rust layout,
unwind paths, contention, scheduling fairness, public peers, or complete
runtime identity. No captured program ran. No progress gate was changed.

## Reproduction

Use Rust 1.95.0 with offline dependencies. The two release code objects
and each pair of linked test executables agreed. Archive metadata differed.
The validation log retains failures of repository-wide checks.

```sh
p=research/work-items/RE-012-node115-gossip-nv-execution
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin
for n in 114 115; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" cargo +1.95.0 build --offline --locked \
    --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
    --test gossip_batch --test gossip_execution
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
