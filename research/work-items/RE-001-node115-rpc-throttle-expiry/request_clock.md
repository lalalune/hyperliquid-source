# RE-008 #3926 | When does a pending block request stop suppressing retries?

After a state step, sweep the request book on the first call and when
the clock is **strictly later** than the last sweep plus 60 seconds.
During that pass, remove an entry only when the clock is **strictly
later** than its last accepted request plus 30 seconds. A completed
entry still expires. Only removed entries that were pending appear in
the diagnostic. The one-second retry rule after completion is separate
and allows equality.

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `824adfe6c63c8641e4132b448ccd46f37f0a3da8`.
All addresses are ELF VAs with exclusive ends. This extends the
[original comparison](README.md) into the independent Rust consensus
model. No coverage registration or gate change.

## Reproduce the behavior

The [request sink](../../../src/node115-consensus/src/voting/request.rs)
already recorded multiple reasons for the same block and refused to
issue another action while that request was pending. It lacked the
owner's periodic removal step. The [Rust tests](../../../src/node115-consensus/tests/request_expiry.rs)
submit the same missing key to `TwoChainCommitStore` four times,
calling `prune_if_due` **after** processing each input. The caller
retains the sweep timestamp alongside its book, even when the book is
empty. The original path omits the call. [Observed output](lifecycle.log)
shows the queue and entry after each step.

| Clock offset | Input word | Base queue | Queue with sweep | Book after sweep |
| --- | ---: | --- | --- | --- |
| 0 | 18 | 18 | 18 | 18 |
| 60 s | 19 | 18 | 18 | 18 |
| 60 s + 1 ns | 20 | 18 | 18 | empty |
| 60 s + 2 ns | 21 | 18 | 18, 21 | 21 |

The cleanup creates no request. The next missed lookup does.
A pass returns the counts before and after removal and the pending
ranges in logical map order. `None` means the pass was skipped.

## Evidence

[cadence.py](cadence.py) checks the captured image, complete frame
boundaries and selected operands. [cadence.log](cadence.log) retains
the disassembly, byte strings and frame digests. The earlier static
packet establishes the 30-second predicate and collection in both
map representations. The additional bindings are as follows.

* The constructor loads the binary64 value 60 at 0x2e1c56f. It stores
  this value at stack offsets +0x948 and +0x960, each with a zero
  date. The 0x308-byte copy at 0x2e1cc50 takes source +0x670 to
  +0xdd8. The final state copy at 0x2e1cf68 starts at +0xd20.
  The two periods therefore land at state +0x390 and +0x3a8.
  The statistics test uses the first. The RPC pass uses the second.
* At 0x2e0f986 slot 0x64e0008 resolves to 0x154ce40. An absent date
  branches to the update. Otherwise the gate uses signed date and
  unsigned second and nanosecond comparisons. Equality returns zero.
  Success stores the new triple and returns one. Failure skips the
  sweep at 0x2e0f98e. Calendar overflow selects the maximal timestamp
  at 0x4679d0.
* The vote passes state +0xb8 to 0x2e20050. Its map at +0x228 and count
  at +0x240 coincide with the owner's +0x2e0 and +0x2f8. Acceptance
  writes the word at +0, the request clock at value +0x20 and one at
  +0x38. Both completion paths clear +0x38 and update +0x2c, leaving
  the request clock in place.
* The owner loads the original count into R13. The tree path saves
  and restores it via R14. The final count goes into R14 at 0x2e0fd97.
  The writer at 0x25edbb0 reads the two counts at +32 and +40 followed
  by a borrowed vector at +48. Each 40-byte entry carries the key at
  zero and the word at +32. The range encoder at 0x27860c0 names the
  fields `after_round` and `until_block_hash` in that serialization order.

## Validation

From the repository root, use Linux x86-64, Python 3.12.3, Capstone
5.0.7, the pinned LFS inputs and locked offline Rust 1.95.0. Only the
local Rust models run. The node is read statically.

```bash
p=research/work-items/RE-001-node115-rpc-throttle-expiry
export CARGO_NET_OFFLINE=true GIT_CONFIG_GLOBAL=/dev/null
python3 -B "$p/cadence.py" | diff -u "$p/cadence.log" -
python3 -B "$p/verify.py" --controls
python3 -B "$p/relations.py"
python3 -B tools/run_tests.py tests --only test_node115_rpc_throttle_expiry.py
for mode in "" "--release"; do
  cargo +1.95.0 test $mode --offline --locked --manifest-path src/node115-consensus/Cargo.toml \
    --test request_expiry --test vote_batches --test commit_requests --test timed_vote_map \
    --test multistep_trace --test register_batches -- --test-threads=1
done
sha256sum -c "$p/MANIFEST.sha256"
```

The original control generator passed mutable byte arrays to an
immutable ELF reader. Three of four tests failed, including a check
that saw the same input-type error for all 125 controls. Freezing
each completed test input restored the original `records.json`,
`controls.json` and `relations.json` byte for byte. The reader is
unchanged. The Rust tests exercise all 256 four-row partitions of
completed, pending, expired and retained requests. Eight deliberately
incorrect implementations failed in isolated copies. The original
321-step trace and both mempool report builds reproduced their prior
outputs. Their selected request source checksums follow this revision.

The separate [calendar comparison](check_clock.rs) links the local
consensus model and the existing Chrono 0.4.38 dependency. It checks
a full 400-year Gregorian cycle spanning year zero, normal and leap
second inputs, and one nanosecond below, at and above both deadlines.
There are 1,753,164 decisions. No dependency was added to consensus.

```bash
p=research/work-items/RE-001-node115-rpc-throttle-expiry
d=$(mktemp -d work/prune-check.XXXXXXXX)
cargo +1.95.0 build --offline --locked -p chrono --release --manifest-path src/node115-base/Cargo.toml --target-dir "$d"
cargo +1.95.0 build --offline --locked --release --lib --manifest-path src/node115-consensus/Cargo.toml
files=("$d"/release/deps/libchrono-*.rlib)
rustc +1.95.0 --edition 2024 -C opt-level=2 -L dependency="$d/release/deps" \
  -L dependency=src/node115-consensus/target/release/deps --extern chrono="${files[0]}" \
  --extern node115_consensus=src/node115-consensus/target/release/libnode115_consensus.rlib \
  "$p/check_clock.rs" -o "$d/check_clock"
"$d/check_clock"
```

The API assumes valid packed clocks and boolean flags. It models the
logical request book. Physical tree repair, allocator effects, concurrent
execution and the complete owner loop remain open. The caller still
supplies the clock and invokes the end-of-step pass. Can the compact
JSON row be matched from the typed counts and ordered ranges?
