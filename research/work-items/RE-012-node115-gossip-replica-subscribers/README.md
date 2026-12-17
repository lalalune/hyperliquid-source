# RE-012 · Which replica subscribers get the completed block?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
of `artifacts/node/115/hl-node`. All VAs below refer to this target.

## Evidence

Change types: non-ui

Proof of change: [ReplayConnections::publish_replica](../../../src/node-runtime/src/connections/replay.rs)
takes the converted block by reference and builds one shared stream message
on the replica table. The callback receives a connection ID and a scheduled
message. [The subscriber test](../../../src/node-runtime/tests/gossip_relay/subscribers.rs)
checks clock and encoder order, selection and draw counts, due times, pointer
sharing, reference counts and the remaining connections. The [worker test](../../../src/node-runtime/tests/gossip_replay/bundles.rs)
now runs both height 121 and 123 with 43 attachment lists each, including
all-rejected inputs. It compares all bytes at delivery and uses the block
again on the archive and slow paths.

Test results: [360 recorded schedules](subscribers.jsonl) cover 861
attempts, 511 successful deliveries, 350 removals, 425 rejected random
words and 72 empty selections. Both optimized test links pass the five
integration tests. The runtime object and linked executables compare
equal between builds. [Commands, source hashes, compiler results and
repository check limitations](validation.txt) include the initial build
failure from a private re-export. The fixed-width formatter is now
available within the crate.

Runtime logs: [Static instruction observations and controls](records.json)
and [hash-bearing records](hashed.hex). Only independent Rust, Python
and synthetic inputs ran offline. No execution of the captured node.

## Source of the schedule

* At 0x5a6ef0a the fast worker loads its subscriber table at +0x650.
  It sets the group byte to zero, samples the clock through 0x64e0990,
  and invokes 0x4e09ab0 through 0x64eb2d0 before the table lock. The
  [prior worker](../RE-012-node115-gossip-replay-worker/README.md)
  established when the height contributes tag 1 or 2. At 0x4d6d450
  tag 1 selects a one-entry map with key `Hash` at 0x459e7c and 32
  bytes from +1 converted to fixed hex. At 0x4d6db01 tag 2 selects nil.
  [wire.py](wire.py) follows the actual writer with the
  [previous conversion cases](../RE-012-node115-gossip-replay-bundles/README.md)
  for both tags, including growth and the two initial counts of one.
* Both 0x5a635a7 and 0x5a6f0a3 call 0x5b74af0, which compares the
  group byte at +0xa4 in the value. Both 0x5a635bc and 0x5a6f0b3 call
  0x4e36fb0, which shuffles through 0x5a8a610. This matches the
  [relay observations](../RE-012-node115-gossip-connection-updates/README.md).
  This path does not query the transaction FIFO or refresh ranks.
* Each selected ID takes one reference at 0x5a6f155. The same 12-byte
  clock sample is reloaded before adding 70,000,000 nanoseconds through
  0x64e0f78. Failed date conversion selects the maximum datetime. The
  [value check](verify.py) includes ordinary day and year rollover, leap
  seconds and the last valid nanosecond. Changing the group byte or the
  low bit of the delay changes the observed deliveries.
* The closed bit at 0x5a6f240 branches to a reference decrement, undoes
  the pending count and appends the ID for later deletion. Success
  stores the timestamp and shared owner in a 24-byte slot and publishes
  the bit at 0x5a6f4a9. The removal loop calls 0x4ddc860 at 0x5a6f59a
  under the table lock. It unlocks at 0x5a6f837 and releases the original
  reference at 0x5a6f8ae. An empty selection still incurs serialization.

## Limits and reproduction

[send.py](send.py) starts at 0x5a6ef0a and stops before 0x5a6f8c3.
It supplies the entry frame, time, ready TLS words, message owner,
allocation, memory and drop boundaries. The serializer is interpreted
separately. Visitation flags refer to the subscriber run. FDE hashes,
linked call and slot destinations and Capstone instruction lengths are
checked from the target. The tests cover sorted ring tables of up to
eight rows with no contention and a ready segment. Tree storage,
concurrent removal, new segment allocation, last sender teardown, live
transport, the production executor, other response values and binary
identity remain open. There is no new matched-byte credit.

Run at the repository root with the offline cache, Capstone 5.0.7 and
rustc 1.95.0.

```bash
p=research/work-items/RE-012-node115-gossip-replica-subscribers
d=work/runtime-gossip-115
python3 -B "$p/wire.py"
python3 -B "$p/verify.py"
for n in 122 123; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline \
    --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
