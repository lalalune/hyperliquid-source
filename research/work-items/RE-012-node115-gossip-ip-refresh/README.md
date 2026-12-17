# RE-012 | Post-apply peer refresh, comparison and replacement

Component node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends
[execution publication](../RE-012-node115-gossip-validator-publication/README.md)
through both previously skipped branches of 0x4dfe6d0. The Rust
implementation is in src/node-runtime/src/peer_sync/{refresh,ips}.rs.
The changes to peer_sync.rs and tests/nv_execution/{ips,refresh}.rs
expose and check the joined path.

## Observed control flow

[Instruction records](records.json) give ELF VAs, actual bytes, FDE
hashes, section offsets in the file, branch controls and bindings.
The static evaluator runs the constructor at 0x4dfe550 for a present
local key. It copies 20 bytes at +261, writes zero at +260, places a
30.0 double at +278 and clears the date at +280. The stack arguments
become the two Arc pointers at +290 and +298. In the other mode,
+260 is 1 as established by the [NV startup path](../RE-012-node115-gossip-replay-state/README.md).
The branch at 0x4dfe71c then skips even the clock read.

* The indirect calls at 0x4dfe756 and 0x4dfe762 read time and run
  0x154ce40. We supply the clock and interpret the interval conversion,
  time addition and date addition. A missing prior date or a time
  strictly beyond the old time plus 30 seconds writes the new time.
  0x4dfe774 gates the call through 0x4f207d0 to 0x4fcb120.
  The writer word at firewall+6a8 holds 8 during 0x57d27d0.
  The outer timestamp has already advanced. The reload result does
  not control reporting.
* 0x4dfe807 and 0x4dfe821 run the [builder and filter](../RE-012-node115-gossip-computed-ips/README.md)
  on every local-key call. R8 at the filter is the saved cadence
  decision. Each 0x4d56a00 lookup sees reader count 16. The reader
  label at 0x93ec53 is firewall_filtered_check_is_blocked.
* 0x4dfe88e reaches 0x4fc7980 through 0x4f1a940. Under the view
  reader, 0x4e06630 compares map lengths and ordered entries.
  0x52409f0 compares the sets at +6d0, +6e8 and +700, stopping at
  the first difference. The observed reader word at +6a8 is 16.
  Separate mixed tree/ring probes check equal rows and mismatches
  in a key or the last IP octet for sizes 1, 2, 5 and 11.
* Equal views drop the candidate through 0x4dfe996 after releasing
  the read lock. A difference enters 0x4dfe947 and 0x4fca680.
  0x4fca874 drops the previous payload at +6b0 with writer word 8,
  then copies the replacement. There is no second comparison.
  Both locks are free by the schedule swap. The ready queue and
  closed-receiver paths both preserve the new state.

## Reproduction

```sh
python3 -B research/work-items/RE-012-node115-gossip-ip-refresh/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test nv_execution
(cd research/work-items/RE-012-node115-gossip-ip-refresh && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Validation log](validation.txt) includes versions, source hashes, release objects, independent linked tests, 221 runtime tests, 52 selected hl-node tests and 257 focused Python tests. The release objects and linked tests match each other. Archive metadata and archive hashes differ. The earlier full repository test run has failures listed in the log.
- Proof of change: [45 schedules](cases.jsonl) cover 300 sends with 147 closed, 36 NV bypasses, 264 comparisons, 3,924 firewall queries, 80 refresh attempts and 19 reports. They include 20 deadline equalities, 15 rollbacks, midnight rollover and 46 reload callbacks retaining the old rules. Of 204 replacements, 131 happened between refresh attempts and 81 preceded a failed send. 60 candidates were discarded. Each of the four fields independently caused a replacement.
- Runtime logs: [Offline evaluator and Rust results](validation.txt). Eight scratch mutations change recorded outcomes. No captured artifact execution or network access.

## Scope limits

Reader and writer observations use uncontended locks and disabled
profiling. Rust uses ProfiledRwLock and compares logical ordered map
entries across representations. The test checks lock acquisitions and
the view inside the send callback. The labels, offsets and control
flow are observed. The field names and Rust types are inferred.
The hook at 0x57d27d0 supplies retained or replaced synthetic rules.
Its own file cadence, metadata and parser are a separate question.
Queue state is reset between calls while the publisher, peer view,
rules and wall-clock history persist. These schedules use empty stake
and jail histories and a populated current stake input. Nonempty
histories are checked separately in the related packets. Allocator,
clock, timer initialization, log formatting and final failed-message
disposal have the boundaries described in the evaluators. Native
contention, unwinding, layout, byte identity and full-node integration
remain open. No normalization or progress gate change.
