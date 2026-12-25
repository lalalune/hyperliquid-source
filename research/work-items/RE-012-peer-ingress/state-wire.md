# RE-012-peer-ingress · Startup state transport

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node. Initial base `5506de94ef2a31c86cdd484c32c9ed4716f27054`.
The source receiver used one 60-second timeout for the whole greeting
and clamped every reply and restart to 256 MiB. Which inner deadlines
and size does the non-validator actually select on the state path?

## Observations

[Target excerpts](state-wire-target.txt) retain the bytes of the selected
instructions. Disassembly starts at each FDE entry. No normalization,
native target execution, whole-function comparison or new window credit.

* In the [mode 2 caller](../RE-012-node115-nonvalidator-mode2-startup-route/catchup-greeting/README.md),
  `0x2ad7d5f` sets the byte at child +0x219 to 1. The copies starting
  at +0x98 and the 0x70-byte prefix place it at +0x1f1 of the inner
  future. This is separate from the three encoded bytes `01 00 00`.
  `0x2b67f1b..0x2b67f22` copies it to +0x1eb. The load at
  `0x2b686e8` and store at `0x2b68770` pass it to +8 of the reader
  at +0x228. The call at `0x2b687a7` enters `0x2b788e0`.
* The independent selector at `0x2b686fc` supplies 4,000,000,000
  bytes on the state path. The reader tests +8 at `0x2b78941` and
  the enabled path loads binary64 40.0 at `0x2b78970`.
  `0x2b799fc` and `0x2b79a72` supply the 4,000,000-byte chunk and
  binary64 20.0. The [page caller](evm-budget.md) uses the same
  reader with a smaller limit.
* For the [greeting write](../RE-012-greeting-deadline-115/README.md),
  the zero at `0x2b6847a` disables the adjacent override. The
  selection at `0x2b7b291` supplies 20.0. The outer [root timer
  and retry delay](redial.md) remain 60 and 2 seconds respectively.

Reproduced the checked-in mode 2 trace with Python and Capstone 5.0.7
and compared its complete stdout with `trace.log` using `cmp`.
For the additional projection use the same script up to, excluding,
`base=project({})`. In memory, extend `path(m,0x2b686da,0x2b68720)`
to end at `0x2b68776`, and append `g(base+0x230,1)` to the returned
tuple. The original projection already copies four bytes at +0x217.
Compare `project({})` with `project({a:elf.read(a,1)[0]^1})` separately
for each address. Flipping `0x2ad7d65` changes only the timed flag to
zero. Flipping `0x2b686fe` changes only the ceiling to 1,000. These
controls concern the selected ready path and leave the ELF untouched.

## Inferred integration

All changed implementation and test regions are covered by
`INFERRED #115 RE-012-peer-ingress` markers. The opt-in and resource
policy are local choices. No edits to the frame plan, wire decoder,
consensus, state admission, storage implementation or byte registry.

* `src/hl-node/src/observe/bootstrap.rs` passes one socket through the
  greeting and pages. Blocking reads use absolute deadlines for the
  five-byte prefix and each body chunk. A short read consumes the
  remaining chunk time. No inner timer extends the outer deadline.
  Scheduling, CPU time spent decoding and simultaneous timeout and
  readiness are still different from asynchronous polling.
* `src/hl-node/src/cli.rs` and `src/hl-node/src/observe.rs` accept
  [an explicit local allowance](../../../src/hl-node/README.md#requesting-a-startup-checkpoint).
  The default remains 268,435,456. The wire body, LZ4 expansion and
  decoder claims are bounded separately. A large allowance can require
  several times its value in memory. This is independent of disk costs.
* `src/hl-node/src/observe/bootstrap/receipt.rs` bounds the combined
  saved proof and state in this invocation, excluding framing fields
  absent on disk. It still derives height from the state and repeats
  admission. The receipt cannot choose its own budget.

## Evidence

Change types: non-ui

Proof of change: The previous source binary at `618d22befd1af33252b0d13e0c9b37efdeaa0ee3`
and the candidate have the same framing and admission code. The blocking
adapter now retires a stalled connection before the root timer expires.
The operator can opt into a larger state without increasing the EVM budget.

Runtime logs: RE-012 on the target above. Linked addresses are ELF virtual
addresses before load bias. Commands for each FDE are in the target log.

* [Loopback controls](state-wire-negative.log) use a Testnet override
  with just 127.0.0.1 and no keys. Read the eight-byte framed greeting
  on port 4001 and send `00 00 00 01 00` without the body. The previous
  build was still waiting at 26.010 s. The new build redialed in 22.012 s.
  Sending only `00 00 00 01` gave 42.022 s. Complete the last exchange
  with Kind5. Both builds stopped on refusal. Separate wire, LZ4 and
  bincode bounds stopped without retry or publication.
* [Host checks](state-wire-checks.log) include the new process cases
  in `src/hl-node/tests/bootstrap_gossip.rs`. A 268,435,530-byte frame
  failed immediately by default. With 300,000,000 allowed, empty
  votes failed the real quorum check. Reopening the saved proof with
  one byte too little failed before admission. The exact combined
  size reached quorum rejection. The receipt claimed the maximum.
  Synthetic success tests inject a vote result only in test binaries.
* [Linux x86-64](state-wire-linux.log) used the same locked offline Rust
  build and Debian guest setup as [startup](startup.md). The source
  build loaded signed Testnet metadata index 1340 and policy 16, rejected
  an old local test checkpoint and read status at 827588162 and
  827589292. The guest exercised the large state transfer over loopback.
  Public status is unauthenticated. No public state acceptance,
  public block transfer, execution or binary equivalence is claimed.
* The isolated Linux peer run answered both return checks, recovered
  the missing round and matched the sender's local root at height 2.
  A separate three-process relay test recovered after restart and checked
  height 207. These fixtures have their own test state and signers.
* On integrating `0ac6e4c9e0c865586984a1952bc0225b5e803c93`,
  39 focused host and 21 Linux startup and gossip tests passed again.
  The guest runs skip the separate heavy RocksDB unit by default.
  Both host runs explicitly included it. The updated Linux executable
  received Testnet status at 827602397 and 827603710. On the host,
  one request for round 1011236524 returned `Peer-only request`.

Test results: The logs bind the candidate to source and executable hashes.
The two large tests need space for RocksDB compaction and the decoded state.
Run the focused cases with Rust 1.95.0. For the ThinLTO test on macOS,
pass `--target=x86_64-unknown-linux-gnu` and the Zig 0.14.1 Linux linker
through a temporary rustc launcher. The default Mac output failed its ELF
object check. The source and recorded packet were unchanged.

```sh
q=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/catchup-greeting
python3 -B "$q/trace.py" | cmp - "$q/trace.log"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test bootstrap_gossip -- --include-ignored --nocapture --test-threads=1
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --target x86_64-unknown-linux-gnu --no-run --bin hl-node --test bootstrap_gossip
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --target x86_64-unknown-linux-gnu --no-run --test sync_gossip --test loopback_processes
python3 -B tools/run_tests.py --only test_nonvalidator_catchup_115.py \
  test_gossip_rpc_connections_local_state_115.py test_gossip_rpc_request_115.py \
  test_node_runtime_i3927_hl_node_cli_validators_and_opts_115.py
# In the test directory with a loopback override for the stall controls
hl-node --chain Testnet run-non-validator --bootstrap-gossip snapshot
# In the authorized Testnet guest with pinned public metadata
hl-node --chain Testnet run-non-validator --observe-gossip status --gossip-release 1340
# Bounded read-only host request
hl-node --chain Testnet run-non-validator --observe-gossip latest
```

Logs replace local build paths, ephemeral ports and public peer addresses.
Repeated synthetic freeze warnings and build diagnostics are omitted.
The next external check requires admission from an actual Testnet peer
and a signed state followed by the contiguous or gap-filled live batch.
