# RE-012 #11358 · Scheduled cancels from named state files

Integrated `hl-node` and the #3919 begin-block work. Base
`bdf0209e0c6575b86b7744231799e5ca62c6ec45`. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [earlier order work](../RE-010-i3929-schedule-cancel/README.md)
runs existing deadlines. A new request previously stopped a whole
block after a state-file start, even when clearing a time. Also, the
ordinary block runner called the request core without the unsigned
limit check in its caller. It reported a calendar or volume error
for a deadline of `u64::MAX`.

## What #115 did

[verify.py](verify.py) derives three synthetic starting files from
[clocks.rmp](../RE-012-i11358-state-file-clocks/clocks.rmp). The reader
and writer must round-trip each file exactly. The same exchange then
passes through successive blocks. Addresses below are ELF virtual
addresses. The clock and post-only steps follow
[clocks115.py](../RE-012-i11358-state-file-clocks/clocks115.py).
The comparison supplies the result of signer recovery to 0x54848e0.

* The path taken here is 0x55358b0 to 0x5569580. It differs from the
  [central arm](../RE-010-node115-schedule-handler/README.md) at
  0x2c06530. Admission runs before the wrapper's comparison. At
  0x5535d67..0x5535d8b the unsigned time is checked against
  0x0ccccccccccccccb and the presence bit. An excess writes 0x154 at
  0x5535da3. Reusing an old nonce still gave 0xcd first.
* At 0x55695b9 the vector count comes from +0x7d0. The loop advances
  by 0x510, calls 0x4716be0 and adds fields +0x50 and +0x58. Spot uses
  0x4716cc0 at 0x556972f and +0x40/+0x48. The first sum must reach
  100,000,000 even for a clear. The account B fixture has 99,999,999 scaled
  and 200,000,000 raw. One additional scaled unit in a second
  clearinghouse suffices. That synthetic second house tests the lookup
  only. It has no second order book.
* The too-soon and too-many replies are at 0x5569b04 and 0x5569b57.
  A deadline five seconds out still fails with ten triggers. A later
  one gives 0x11c. The last convertible millisecond is
  8,210,266,876,799,999. The next gave 0x89 at 0x5569bf2.
* The [earlier expiry comparison](../RE-008-node115-begin-block-schedule-cancel-expiry/README.md)
  stopped at the cancellation handoff. Here, on a new bucket, the
  interpreter follows 0x54b8f70 through the call to 0x54dcfe0 on the
  loaded exchange, up to 0x54b92a6 or 0x54b96ba. It runs the actual
  cancellation and then the actions. In the fire sequence, a block
  one nanosecond before the first deadline starts a bucket. The next
  block is exactly at the deadline in the same bucket. Orders remain
  until the next bucket. A request in that later block sees the firing.

## Rust comparison

The block runner checks the same limit before calling the existing
[volume and time implementation](../RE-010-node115-schedule-cancel-source/README.md).
It uses the trading venue as before for ordinary blocks. A named
start keeps both account volume lanes for every perpetual DEX and
spot. Zero pairs have the same lookup result as missing users.
No action admitted after such a start changes these sums. The
underlying named rows are retained, including their order.

Local class-section tag 2 holds the pre-existing class row and the
sparse volume rows. This is a local design. Tags 0 and 1 re-encode
unchanged. An old directory without the rows can still run its old
actions but refuses a schedule. An older binary cannot read tag 2.
This costs storage proportional to nonzero volume rows. The #115
state file keeps its existing format.

Each [TSV row](steps.tsv) gives the series, input SHA-256, block offset
in milliseconds and additional nanoseconds, account, absolute deadline
in milliseconds, reply and SHA-256 of the entire file after that block.
`None` clears a deadline. A dash is an empty block. The Rust tests
construct their own inputs, check the initial digests, parse the wire
actions with synthetic signatures, supply the recovered signer, run
the plan and reload the ledger between blocks. The input and output
hashes are assertions only.

The comparisons use the existing `state_orders::Node::after` projection.
It sets `stakes.current_round` and `jailed_signers.current_round` in
`c_staking` to the test block round. The production writer on this base
leaves those two fields unchanged. Thus the 38 complete file comparisons
are test-assisted. No target file bytes or reply values enter the Rust
transition. No independent rebuild or acceptance gate is claimed.

## Offline reproduction

From the repository root with the pinned capture available for reading
and vendored dependencies present, on Linux x86-64 with Python 3.12
and Rust 1.95.0, run

```sh
p=research/work-items/RE-012-i11358-restored-schedules
(cd "$p" && sha256sum -c MANIFEST.sha256)
unshare -Urn python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
unshare -Urn bash -ec '
  ip link set lo up
  test_node() {
    cargo +1.95.0 test --locked --offline --message-format short \
      --manifest-path src/hl-node/Cargo.toml "$@"
  }
  test_node --lib -- state_schedules a_scheduled_cancel_runs_once --test-threads=1
  test_node --test state_file_start --test block_actions --test abci_state_file \
    --test checkpoint_spot_books_orders --test state_file_cli_115 -- --test-threads=2
  test_node --lib -- --test-threads=3
'
```

The final command reproduces the pre-existing class test failure on
this base. See the [selected output](offline.log) for that control,
the separate combinations and the three source mutations. The run
used a private build tree and an existing vendored RocksDB archive.
A fresh build can use the bundled RocksDB source instead.

The observed slice includes five sequences on the same day. It excludes
other begin-block work, unrelated host services, signature recovery,
bundles, vault and multi-signature routes, native overflow diagnostics
and unsupported order layouts. No raw executable or link comparison
was made. The next question is which block entry writes both staking
rounds and when the production file writer can preserve them directly.
