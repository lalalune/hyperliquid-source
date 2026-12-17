# RE-012 | Which replay bytes and timestamps enter each connection queue?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the local sources
hashed in [validation.txt](validation.txt). Scope covers connections.rs,
connections/replay.rs and tests/gossip_relay.rs in node-runtime and the borrowed
block writer in node115-replay-wire-encoder. It joins the
[worker](../RE-017-node115-replay-skipped-cache/README.md),
[owners](../RE-017-node115-replay-connection-carrier/README.md) and
[scheduled channel](../RE-012-node115-scheduled-forwarders/README.md).

## Decision at the queue

The call at 0x5a6e39c passes selector 1 for a null-first transaction pair.
On the admitted block path 0x5a6e42d and 0x5a6e43d pass the same pair first
with selector 0, then 1. Each callback samples UTC once at 0x5a63123. It
constructs the full serialized owner and calls 0x4fba210 for a second owner.
That helper retains the block, clears the second pointer and invokes the
same serializer. With a null block the helper returns zero.

0x5b74af0 selects each connection whose +0xa4 byte equals the selector.
0x4e36fb0 calls 0x5a8a610 before the loop. For counts through u32::MAX it
multiplies a random u32 by the remaining span, rejects a low half above
`(span << span.leading_zeros()) - 1`, then swaps the selected high-half
index with the last remaining slot. The wider arm at 0x5a8a6e0 reads two
words, low first. The caller supplies words in Rust.

- Selector 0 retains the full owner at 0x5a63820.
- With selector 1 a transaction takes 0x5a63832. The 136-byte rate,
  delimiter 1, 32-byte output and the exact bytes from the second owner
  feed 0x5cda910 and 0x5cdad40 including permutation 0x5cda380. The
  resulting Keccak-256 digest reaches 0x57e6750 before enqueue. An
  occupied entry skips the append. Otherwise the digest enters the index
  and circular FIFO. The limit at +0x40 applies even at zero. Oldest keys
  leave both structures. The transaction still uses the full owner.
- With selector 1 a block iterates the 32-byte keys at block +0x18/+0x20.
  Each hit advances to the next key. Exhaustion, including zero keys,
  selects the bare owner. The first miss selects the full owner without
  adding any keys. A miss with at least 100 indexed keys makes a transient
  copy of the requested keys and frees it before the same full-owner join.
  0x5a6372c distinguishes a ring from a B-tree. Both lookups agree on
  these outcomes. The Rust mapping uses header.hashes and distinguishes
  absent attachments from a present empty vector.

## Scheduling and removal

Locations 0x64b8648 and 0x64b8660 identify node/src/connections.rs lines
164 and 167. The [membership search](../RE-017-node115-replay-override-membership/README.md)
passes its byte through 0x4f0fce0 to 0x4fbb630. After the tracker call at
0x4fbb706, a nonzero last-error field reaches the reporter and rejoins
the same branch. A nonzero field at guard +0x40 or a local match enables
the map copy. Otherwise the sentinel 2^63+1 bypasses all delay work.

With scheduling enabled, 0x5a63970 first looks up the four-byte destination
at connection +0xa0. A matching rank overrides the configured order.
Fallback uses the first matching present slot or the list length. An absent
slot consumes a position. 0x5a63ae4 converts the unsigned interval to f64,
multiplies by 0.001, then multiplies by the independently converted rank.
0x15ed960 converts seconds. The caller caps the combined nanoseconds at
i64::MAX and uses 0x162a9a0 and 0x16290d0 for checked calendar addition.
The fallback at 0x4679d0 is 262142-12-31 23:59:59.999999999.

0x5a63c94 increments the outstanding count. An open channel reserves two
units of state and 0x581a8b0 publishes the 12-byte timestamp and shared
owner at +16 in a 24-byte slot. A closed channel releases both counts and
records the connection ID. After attempting every selected peer, the
callback calls 0x4ddc860 on each failed ID before unlocking. Separate IDs
with the same address have separate histories.

## Offline checks and limits

From the repository root run

```sh
python3 -B research/work-items/RE-012-node115-gossip-connection-updates/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test gossip_relay
```

[records.json](records.json) binds FDE extents and hashes, relocations,
instruction counts, value comparisons and 18 in-memory operand controls.
The first tracker-branch mutation survived with membership also true.
An unlisted local address isolates that branch in the retained test.
[cases.jsonl](cases.jsonl) holds the 32 sequences for the Rust comparison.
They carry the observed surviving FIFOs into each next synthetic callback.
The Rust test supplies fresh rows and checks each attempt, successful wire
decode, shared owner count, exact time, removal and final membership. It
also rejects invalid block time before the first queue operation.

The interpreter follows the callback with valid prepared inputs. It uses
serializer tokens, supplied clock and configuration, simulated successful
allocation, initialized shuffle state, uncontended locks and existing queue
segments. File refresh, diagnostic output, libc copies and comparisons,
destruction and the rank-tree clone are boundaries. Digest-tree lookup
uses ten leaves. Digest insertion and failed-row removal exercise circular
storage. Tree mutation, allocation failure, contention, RNG refills, huge
collections and native scheduling remain open. The two selector names and
IPv4 addresses are logical interpretations at registration. The source
of the tracker flag, subscriber registration, worker parent gate, later
network writes and process startup are outside this result.

No captured artifact ran. The two local release builds agree on the runtime
code object and linked relay tests. Their metadata differs. The earlier
repository-wide run has failures listed in the log. No byte registry,
coverage denominator or identity milestone changes here.
