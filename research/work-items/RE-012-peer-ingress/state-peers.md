# RE-012-peer-ingress · Finding a state provider after failure

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node. Initial base `2e2d043e2f70e22ba320216f06b8f9d17fa8c3c8`.
Does a failed mode-2 startup transfer use the peer list, and which
address and queue does it use? The source client previously rejected
`--discover-gossip` on the startup path.

## Observed in the ELF

[Selected bytes and results](state-peers-target.txt) use image VAs,
before load bias. [The static projection](state-peers.py) checks the
input digest, decodes from the FDE start at 0x2ad7140 with Capstone
5.0.7 and retains the FDE hash. No masks or captured execution.

* 0x2ad71a8 copies the [configuration](../RE-012-node115-gossip-config-field-types/README.md)
  byte at +0x40 to child +0x56. The adjacent split flag lives at +0x41.
  0x2ad7af4 saves the selected [deque word](../RE-012-node115-nonvalidator-mode2-startup-route/catchup-queue/README.md)
  at +0x50. 0x2ad7ccf saves the address of +0x60 on the stack.
* On the error arm, 0x2adac5f compares +0x56 with one. Unequal goes
  to the timer. Equal copies +0x50 to +0x60, writes 1 at +0x70
  and a pointer to that IP at +0x88. At 0x2adacc4 RSI points to
  +0x70. [The RPC child at 0x2ae0100](../RE-012-node115-gossip-verify-peer/README.md)
  takes an IP pointer at argument +0x18. Tag 1 sends the Peers
  request on 4002 with a 10,000-byte reply allowance.
* 0x2adacd2 tests for pending (0x45). On the modeled ready arm
  0x2adad7b requires 0x44 and 0x2adadb7 requires variant 4.
  The original length reaches stack +0x1308 at 0x2adb6ed. The
  flat iterator uses two 24-byte spans across a wrap. 0x2adba07
  calls [0x5acbae0](../RE-012-node115-peer-response-queue/selection/README.md),
  also used on [live retry](../RE-012-node115-gossip-outbound-candidates/verified-retry/README.md).
  The final flag selects an IP. It carries no proof of identity.
* 0x2adba1a skips the append for an empty original collection.
  Otherwise 0x2adba39 computes the end of the selected four-byte
  words. 0x2adba40 calls 0x2486360 with the same RBX destination
  as the saved-root refill at 0x2ad778b. 0x2adbc85 stores 5.0,
  0x2adbca9 polls the delay and 0x2adbcbd returns to the shuffle.

The projection supplies the selected IP, poll output and flag-selector
output. It evaluates the caller's instructions across 80 cases, including
pending, error, wrong variant, empty, contiguous and wrapped input.
Each of seven one-byte changes in interpreter memory alters results.
It does not model the scheduler, logging, allocations, drops or all
error transitions. The existing shuffle projection still reproduces
its original transcript.

## Inferred source integration

The changes are covered by `INFERRED #115 RE-012-peer-ingress` markers.
`src/hl-node/src/cli.rs` extends the unconsumed queue. Selection, shuffle
and saved-root refill are unchanged. `observe.rs`, `observe/bootstrap.rs`
and `observe/discovery.rs` connect this to the Unix bootstrap adapter.
One opt-in pass can ask each configured root once after failed admission
or retryable remote restore errors. The prior socket and callbacks are
released. A fresh attempt must pass all admission and paired-state checks.
Rate-limit replies skip referral lookup. Local configuration and storage
failures remain terminal. No extra sleep follows success or exhaustion.

Requiring both the command flag and config permission, the single-hop
limit of four distinct new addresses, special-address filtering and
loopback isolation are local policy. The optional first-batch check uses
the original roots without a second referral allowance. Neither a claim
of exact queue ordering nor byte-equivalence credit follows from this.
No changes to the consensus verifier, admission checks or wire format.

## Evidence

Change types: non-ui

Proof of change: [Before and after](state-peers-checks.log) use one
Testnet loopback root. With both opt-ins the dry run changed from exit
2 to 0. Config denial still returns 2. In the Linux process test
`startup_follows_one_flagged_peer_and_rechecks_the_greeting`, six rows
decode to five distinct IPs, including one changed flag. Only one new
IP survives. The test observes the original socket close, tag 1,
the five-second delay, source binding and a fresh state greeting.
Empty signature lists fail quorum. No output directory or recursive
lookup follows. A separate synthetic successful retry after a truncated
EVM stream checks fresh votes, no mixed rows and the saved receipt.

Runtime logs: [Testnet](state-peers-live.log) used the source executable
on macOS with no local config and a specific local IPv4 for callbacks.
Release 1340 and signer policy 16 were checked. The first failed root
returned six peer records and the client queued four. Two roots plus
four referrals made 52 outbound TCP connections under the existing
per-peer timers. No completed callback was logged. All six state attempts
timed out and the command exited 4 at 387 seconds with no checkpoint.
This does not identify why the peers closed their connections.
The independent status reader reports unauthenticated peer heights.
No public state sync, public block delivery or execution is established.

## Integration and reproducibility

Test results: [Host tests](state-peers-checks.log) first ran on the
initial sources (unchanged through `afeaccee4c861b094a0b67a42b4efd3993c2712f`).
After integrating `99e6c22dee7a39ea8004d7f072e2d221831481e7`, 838 Rust
tests and 52 focused Python checks passed. The former count includes
the hl-node library (490), binary and integration tests (234), runtime
(71) and transport (43). Both resource-intensive state and EVM tests
ran on the host. These counts exclude earlier runs.

[Linux x86-64 transcripts](state-peers-linux.log) use the locked
offline build and Debian QEMU setup of [startup](startup.md).
The integrated source produced 42 passing tests on Linux, including
15 binary tests, nine process startup tests, three sync tests, two
relay/restart cases, five state-file tests and eight gossip verification
cases. The large RocksDB unit stayed ignored in this guest. The test
process for the large state frame ran with `--include-ignored`. In the
guest the status reports advanced from 827631016 to 827632733 and the
stale synthetic local checkpoint was rejected. Guests running the
relay, sync, state-file and verification cases had no external NIC.

The initial integrated Zig 0.14.1 cross-build failed even an offline dry
run (SIGILL, exit 132). The guest kernel reported instruction offset
0x118719 in the RX mapping. The source-built image's RX mapping starts
at VA 0x134b000. At 0x1463719 the compiler emitted UD1. Matching 32
preceding bytes and the five-byte instruction against the **source build**
of jemalloc gave object file offset 0x12b899, section .text.do_rallocx
+0x2a9. GNU addr2line traced this to mallocx_arena_get at jemalloc.c:3329
inlined at line 3509. The mask shifts a signed 4095 left by 20.
The Linux build here uses the vendored allocator and original configuration
with `-fwrapv` for that C library. No vendor edits. The failure and
retest logs are both retained. The signed wrapping option is specific
to this cross-build. A native GNU/Linux build was not tested here.

```sh
D=research/work-items/RE-012-peer-ingress
q=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/catchup-queue
python3 -B "$q/trace.py" | cmp - "$q/trace.log"
python3 -B "$D/state-peers.py" | cmp - "$D/state-peers-target.txt"
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test bootstrap_gossip --test sync_gossip --test verify_gossip \
  --test state_file_start -- --include-ignored --nocapture --test-threads=1
# After the initial cross-build, copy the configured jemalloc out/build
# directory to a new scratch directory. Preserve its timestamps.
cp -Rp "$JEMALLOC_BUILD" "$SCRATCH/arena-wrap"
(cd "$SCRATCH/arena-wrap" && rm lib/libjemalloc_pic.a src/*.pic.o &&
 make -j3 EXTRA_CFLAGS=-fwrapv AR="$AR_x86_64_unknown_linux_gnu" lib/libjemalloc_pic.a)
export JEMALLOC_OVERRIDE="$SCRATCH/arena-wrap/lib/libjemalloc_pic.a"
cargo test --locked --offline --target x86_64-unknown-linux-gnu --no-run \
  --manifest-path src/hl-node/Cargo.toml --bin hl-node --test bootstrap_gossip \
  --test sync_gossip --test loopback_processes --test state_file_start --test verify_gossip
```

Logs replace local paths, public IPs and ephemeral ports. The fault
location is relative to the RX mapping. Repeated synthetic freeze
warnings are collapsed. This is focused validation. The earlier
repository-wide test run did not finish.

### Blocker during RE-012 validation

The staging test and `make catalogue-check` both rejected the integrated
base before the node changes could be validated. The data index referred
to the 5,518-object variant from `4a0181c829`, while main retained the
5,503-object [packet](../RE-002-node115-data-objects-crate-builds/README.md)
and 31 nonempty shards from `afeaccee4c86`. The only new shard for that
packet was empty. Rechecked the packet manifest and ran its `verify.py`
against #115. It checked 182,513 bytes and 2,963 pointer slots and
refused seven corruptions. The separate registry repair restores the two
earlier digest pins and runs `make catalogue` for the existing merged
windows. It leaves all imported evidence, windows and gates unchanged.
The checks log records the rejected pins and successful repeat.
