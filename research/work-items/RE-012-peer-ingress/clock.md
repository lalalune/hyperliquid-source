# RE-012-peer-ingress · Signed block clock through replay and restart

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `hl-node`, after [checkpoint execution](execute.md).
The test began at `0e0de9aee30988b09fc6e28ec1163012a6dfcf5f`.
The [transcript](clock.log) pins the integrated sources and executables.

## Observations

A signed header carries a packed date, a second within the day and
nanoseconds. The existing client adapter already checks and preserves
those words. The state-file action planner refused any nonzero remainder
modulo 1,000,000. Simply removing this check also loses the order of
two blocks in one millisecond and the time written to the state.

The [begin-block evidence](../RE-012-i11358-state-file-start/README.md)
and linked instructions identify the comparison at 0x548388c, 0x5483899
and 0x54838a6. On equal date and seconds, an unsigned increase of the
last word takes 0x54838aa. The stores at 0x54838b7 and 0x54838bf save
the old time, then 0x54838c6 and 0x54838ce install the incoming words.
A non-increase skips the clock stores and still reaches the height
update. The [action usage stores](../RE-012-i11361-action-usage-charge/README.md)
at 0x5484ef0 and 0x5484ef3, repeated at 0x54857b0 and 0x54857b3,
also copy all three words. No masks were applied to the listed bytes.

## INFERRED integration

* Carry the remainder only when executing signed blocks on a named
  starting state. Nonce windows and buckets still use milliseconds.
  Preserve the remainder for charge timestamps, agent approval and
  removal, and the guard against a due cancellation. The existing
  state-file policy refuses a non-increasing time. This remains stricter
  than the local comparison inside 0x5483850.
* Keep the old local ledger bytes for absent and whole-millisecond
  clocks. A new local `Started` tag 2 encodes the original row and the
  previous and current remainders. Reject out-of-range values, a
  redundant pair of zeros and truncated rows. This tag has no wire
  meaning. Older builds cannot reopen it. At a state-file restart,
  refuse a legacy initial checkpoint whose original file proves a
  fraction was lost. Reimport that file in a fresh directory.
* The first block saves the starting clock as the previous timestamp. Later
  projections restore both fractions from the ledger. Leap-second
  blocks remain outside the supported timer domain. Reject them before
  they can alias another minute. No changes to the wire decoder,
  signature checks, consensus, engine, root reduction or numbered
  acceptance gates. This does not extend the supported action set.

## Evidence

Change types: non-ui

Proof of change: The new signed fixture first reproduced the former
precision rejection. A broader build then caught a missing initializer
in the claim-reward fixture. Both failures are retained. With a synthetic
Mainnet state, the verified stream moves from 77,000,005 ns through
77,000,006 and 77,000,007 ns in second 50. After each step, a persisted
restart produces identical named bytes. Equal or earlier times, a leap
second and a cancellation due at 77,000,008 ns are refused without
advancing the state. In-memory replay from the original input matches
the restarted result at height 13. The clock words and rejection
boundaries are checked independently of the shared root implementation.
A separate approval fixture keeps the replaced key until the final
nanosecond of its six-second delay.

Test results: 41 static anchors matched and each altered byte was
detected. The 26 action usage vectors reproduced and all six change
controls altered the table. All 507 macOS library tests passed. The
98 focused cases are included in that total. All 63 selected binary
and integration cases passed on macOS. The Linux
x86-64 guest passed 40 tests. Both builds produced the same replay root
at height 13. The guest refused the stale input with exit 4. The two
Testnet status reads returned 827715736 and 827719953.

Runtime logs: [Selected original output](clock.log) includes source
hashes, target bytes, negative controls, the pre-fix failures and both
builds. Public addresses and local build paths are normalized. Only
source-built nodes ran. Public status does not demonstrate delivery
of a public block or validation of a network root.

## Reproduction

Use Rust 1.95.0 and the existing [Linux guest setup](state-peers.md).
The guest ran the three `precise_` library cases, the binary tests
without the ignored large RocksDB case, and the state-file, root replay
and gossip verification integration suites. The host included the
large case.

```sh
python3 research/work-items/RE-012-i11358-state-file-start/verify.py
python3 research/work-items/RE-012-i11361-action-usage-charge/verify.py
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib -- --test-threads=1 --nocapture
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test state_file_start --test node115_real_format_replay_11359 \
  --test verify_gossip --test bootstrap_gossip --test sync_gossip \
  --test observe_gossip --test gossip_override --test nonvalidator_startup \
  -- --include-ignored --test-threads=1 --nocapture
```
