# RE-012 | Which received pairs reach the fast application and both replica sinks?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` and the local files
identified in [validation.txt](validation.txt). The bounded change is in
node-runtime peer_sync.rs, peer_sync/replay.rs and tests/gossip_replay.rs.
It joins the [outgoing callback](../RE-012-node115-gossip-connection-updates/README.md),
the [conversion cursor](../RE-017-node115-replay-cutoff-state/README.md)
and the [RPC cache](../RE-014-gossip-cache-update-115/README.md) on the
worker's selector-1 path. The dependency-free cursor in
node115-replay-completed-payload is compiled from the same source.

## Observations from one receive loop

0x2a92960 takes the initial round from +0x708 and the selector from +0x710.
Slot 0x64e71d0 calls 0x5a6e1e0. The node_fast sampler is initialized once.
R15 and stack +0x168 start equal. We supply ready or closed receive results
at 0x5ab6df0 and observe the following continuations.

- A null-first pair reaches just selector 1 at 0x5a6e39c. Both rounds
  and the RPC cache survive. A closed input reaches 0x5a70087.
- For a block, 0x5a6e3d6 reads one of +0x60, +0x58 or +0xe8 as selected by
  the [parent layout](../RE-017-node115-replay-parent-projection/README.md).
  Mismatch reaches 0x5a70113 with the observed and expected values and
  the node/src/node.rs line 367 column 25 Location. No relay happened.
  Rust exposes this terminal assertion as an error. The caller must stop.
- Equality reaches both selectors in order on the same pair. The selected
  direct quorum round or timeout word supplies the saturated successor,
  stored at +0x168. The converter at 0x4fad300 receives the independent R15
  as parent_round. Zero *input* rows and successor strictly below
  saturating(parent_round + 10) skip application. Consecutive skips advance
  only the identity expectation. The call at 0x5a6e4de still inserts each
  skipped client into the cache.
- For each nonempty input, the decoder at 0x36abb10 receives the bytes of
  the row's second owner. Only result 0x1a2 is retained. The output preserves
  order, duplicate keys, and each unmodified 32-byte source key. Failed rows
  can leave zero output rows while the block still reaches application.
  The worker copies the 88-byte record to the pending slot at +0x5f8
  and retains the individual bundle owners. The original and pending row
  contents, both round fields, clock, hardfork and proposer agree at the
  collector and application boundaries.

## After ordinary application

The application wrapper at 0x5a6ea10 receives the operation label
`run_node_apply_abci_block`. Its vector, height at result +24 and byte at
+32 survive the `run_node_send_execution_state` call at 0x5a6ead6.
The test supplies an unchanged pending block and controlled wrapper results.

0x5a6ec67..0x5a6ec82 selects the [response fingerprint](../RE-017-abci-result-digest-115/README.md)
at heights divisible by 11. At 0x5a6ef3b even a full archive configuration
sends the shared replica serializer tag 1 with a digest or 2 without one.
Only later does +0x6b8 equal to 1 select the [full vector](../RE-017-node115-replay-full-response-height/README.md)
for the archive at 0x5a6f991. Its height equals the earlier wire record's.
The timing handoff follows. Selector 1 takes the 0x5a6fa20 edge into the
[slow sender](../RE-008-slow-abci-block-sender-115/README.md). At 0x5a6fd24
R15 takes the converted round. Even a closed slow channel rejoins the cache
path, after dropping the rejected message and rolling back its count.

Only after the cache call does the saved nonzero result byte select the
wait at 0x5a6e502. The relocation at 0x64e11e8 is clock_nanosleep. The
initial request is 10,000,000,000 seconds, zero nanoseconds, clock 1,
flags 0. Both checks intercept this boundary without sleeping. No inference
about why application requests this wait is needed for the call order.

## Offline replay

```sh
python3 -B research/work-items/RE-012-node115-gossip-replay-worker/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test gossip_replay --test gossip_relay
```

[records.json](records.json) records exact FDEs, relocations, 229 schedules
and 16 rejected operand controls. Increasing the multiply constant's low
byte by one originally still selected height 11. Decreasing the byte by
one changes that outcome. [pairs.jsonl](pairs.jsonl) retains 83 schedules
for Rust, including saturated replacements, timeout jumps, mixed row
dispositions, repeated empty inputs and both slow-channel states.
The Rust test decodes the actual relay output, compares block fields and
response variants, and checks both rounds and cached bounds after each
normal return. Both release builds produced identical linked test binaries.
Archive metadata differs. The earlier repository-wide run still has the
failures listed in the validation log.

This is static interpretation. No captured program ran. The interpreter
supplies the receive, relay, bundle decoder, application and state update,
response hash, archive and timing calls, clock, allocation, slow publication,
empty replica subscription and release boundaries. It follows the real
converter and cache insertion instructions with preallocated circular storage
and uncontended locks. The Rust driver exposes the external operations to
the caller. The other selector's timing logic, changed pending records,
storage growth, contention, application state, file writes and live network
delivery remain outside this packet. It does not establish a service launch,
a state root, native byte identity or full-component closure.
