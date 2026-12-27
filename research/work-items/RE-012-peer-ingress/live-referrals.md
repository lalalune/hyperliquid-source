# RE-012-peer-ingress · Live discovery after a signed checkpoint

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `3a2ab957b183a2955a8848616ff36a956d078d9c`.
Component hl-node. Which candidates may deliver the first live block if
the configured root serves Status but refuses the live greeting?

## Observed

The [startup lookup](state-peers.md) tests the discovery flag at
0x2adac5f and calls 0x2ae0100 at 0x2adacc4. The selector at 0x2adba07
calls 0x5acbae0. The [live worker](../RE-012-node115-gossip-outbound-candidates/README.md)
starts from the root list and tests its own flag at 0x5a859be. The call
at 0x5a866e9 reaches the same selector. 0x5a8671f appends to the queue.
0x5a86a77 returns to the shuffle. Rechecked the [instructions](live-referrals.log)
with GNU objdump. Reproduced the saved catch-up queue trace and the 80
state lookup cases including all seven mutation controls. The wire flag
supplies a candidate address and establishes no identity.

## INFERRED integration

On the base, `observe/bootstrap.rs` unconditionally cleared
`config.try_new_peers` after restore and `observe.rs` created an empty
search. A root that declined the live greeting could therefore leave a
verified checkpoint without any attempts at its referrals.

Keep both original opt-ins. Move the same search through publication
and the root-only status check. After a failed live greeting, consume
the corresponding root's filtered startup rows once. A previously
unqueried root can provide new candidates within the remaining budget.
Only configured roots can supply addresses, with at most one Peers RPC
per root and four distinct referrals across both stages. Each new
connection goes through the normal greeting, return checks and batch
validation. A rate-limit response never consumes or requests referrals.

Sharing the budget and retaining up to four rows are local policy.
This replaces the root-only live fallback policy described in
[state-peers.md](state-peers.md). No wire, quorum, replay or matched
function changes. No byte identity or progress gate claimed.

## Evidence

Change types: non-ui

Proof of change: [Loopback and public traces](live-referrals.log).
The expanded Linux handoff test uses the #115 signed release, synthetic
state votes and a generated validator cluster. The configured root is
127.0.0.84. With one startup lookup the client receives state from
127.0.0.82, checks status at the root, then returns to the referred
peer for live delivery. It requests missing round 51 and verifies
rounds 51–53 across two batches. Another case discovers the peer only
after the live refusal. A changed parent signature, stale status and
rate limit emit no verified batch. The assertions check address binding,
callback replies and that neither a duplicate nor recursive query remains.
These are local fixtures. They do not establish execution or a network root.

Test results: Linux x86-64 under QEMU TCG with two vCPUs. The handoff
case passed. The bootstrap process suite passed nine tests with one
ignored. The first observer unit run passed 15 of 16 selected tests.
A separate retry fixture hit its five-second read timeout at
`observe/bootstrap.rs:1032`. Two large tests were excluded. See the
[build settings](state-peers.md) and the log for exact binary hashes.

Runtime logs: The earlier macOS source build authenticated active Testnet
release 1340, hardfork 1634 and signer policy 16. The two configured roots
closed 16 incomplete state exchanges and two more reads timed out.
No checkpoint was published. With host forwards to guest TCP 4001 and
4002, the new source-built Linux node observed Testnet status heights
830405976 and 830406868 using the same signed index. Seven Peers entries
decoded. The two roots and four referrals timed out on the live greeting.
No callback was logged. The separate latest-round RPC returned
`Peer-only request`. Status and the peer list remain unverified.
Neither the cause of silent closure nor compatibility with every current
Testnet message can be established here. Public IPs are replaced by
consistent labels. Loopback addresses are synthetic.

## Reproduction

Run at the repository root. Only the independent source build was run.

```sh
p=research/work-items/RE-012-peer-ingress
q=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/catchup-queue
python3 -B "$p/state-peers.py" | cmp - "$p/state-peers-target.txt"
python3 -B "$q/trace.py" | cmp - "$q/trace.log"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node published_snapshot_releases -- --nocapture --test-threads=1
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --test bootstrap_gossip -- --nocapture --test-threads=1
```

Authorized public runs used `--chain Testnet run-non-validator` with
`--bootstrap-gossip checkpoint --gossip-bind 0.0.0.0 --gossip-release active --verify-batches 2`
on the host and separate `--observe-gossip status --gossip-release 1340`,
`--observe-gossip 1 --gossip-bind 0.0.0.0 --discover-gossip` and
`--observe-gossip latest` commands in the guest.
