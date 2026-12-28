# RE-010 #11358 · Reserve request weight in a block

Action dispatch and the integrated `hl-node` runner. Base
`bdf0209e0c6575b86b7744231799e5ca62c6ec45`. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The old runner refused the block. It also reported a zero reservation
in `userRateLimit` even after loading a user with a positive `ust.r`.

## What the interpreter reaches

[The existing wrapper comparison](../RE-010-node115-reserve-weight-handlers/README.md)
studied three 153-byte functions. [The lookup comparison](../RE-007-i3920-dex-registry-reserve-weight/README.md)
left the balance and support functions open. Here
[verify.py](verify.py) starts at 0x54848e0 with a supplied signer and
interprets admission, the payment logic and the named writer. The
first probe expected 0x58c2300. It did not run. Tracing the return
address of 0x55f5cc0 gave 0x550fc08. The script now checks the actual
caller and that 0x58c2300 stays outside this path.

All offsets below are linked ELF virtual addresses.

| Site | Observation |
| --- | --- |
| 0x550fbdf..0x550fbec | A weight at or above 0x0ccc_cccc_cccc_cccc gives 0x154. A duplicate nonce fails earlier with 0xcd. |
| 0x550fc03 | The call goes directly to 0x55f5cc0. |
| 0x55f5d08..0x55f5d40 | Look up the optional destination, otherwise the signer, in the usage table at +0x968. A miss gives 0x36. |
| 0x55f5d53..0x55f5d87 | Multiply weight by 500. Overflow and a product at or above the same limit both give 0x154. |
| 0x55f5da3 | Slot 0x64e5078 gives 0x446bdd0. The original signer must have enough withdrawable value. Otherwise return 0x35. |
| 0x55f5de1, 0x55f5df9 | Slots 0x64e7170 and 0x64e7918 resolve to debit 0x447db40 and fee distribution 0x4479590. The fee lanes are zero and cost. Even zero makes recipient rows. |
| 0x55f5e04..0x55f5e17 | Add weight with saturation to the selected row at +0x28. The payer and recipient can differ. |

The margin sequence starts B with 1,000,000,000,000 in cross balance
and 28,930,000 held for orders. A request for 1,999,942,141 fails.
One fewer succeeds, leaving exactly the hold. In the spend sequence
the last 500 units pay for a single request. Five units for A bring
a reservation of u64::MAX minus three to u64::MAX.

## Scope of the comparisons

The synthetic input derives from
[clocks.rmp](../RE-012-i11358-state-file-clocks/clocks.rmp).
The script checks the named round trip and reads balances, the fee
total, and both usage words after each action. It also interprets the
[budget reader](../RE-012-i11361-user-rate-limit-fields/README.md)
at 0x2b91990. That reader uses a second exchange layout. In this
interpreter-only view the spot table stays at +0x3f0, the perpetual
vector moves from +0x7c0 to +0x1330, and the usage table moves from
+0x968 to +0x14d8. An earlier trial shifting the whole address by
0xb70 failed at the spot lookup. The offset projection is an input
assumption. No target memory is supplied to the Rust implementation.

The [TSV](actions.tsv) has 29 rows over three fresh sequences. Each gives

1. sequence, block index, payer, requested weight, optional recipient
   and nonce offset. The block time is 1,704,164,645,838 ms plus the
   index. The nonce uses the same base plus the offset.
2. reply, payer and destination balances, balances of the 0x01,
   0x08 and 0x05 fee accounts and the collected fee value.
3. for payer and destination in that order, charged weight, reserved
   weight and the four budget words (volume, used, cap and surplus).

A dash means absent. Addresses repeat the respective byte 20 times,
with F = 0x0f, A = 0x91, B = 0x23, C = 0x12 and X = 0x63.

The Rust tests use the existing trade and margin ledgers, parse
the signed-action format, supply the recovered payer and reload the
ledger between blocks. They compare the reply and every recorded
balance and budget. A separate offline integration uses the existing
synthetic signature fixture and the ordinary recovery path, checks
the fee recipients with active validators, and queries `userRateLimit`
over isolated loopback after persisting and reopening.

Local replay records with reservations start with 0xff, reserved
for a leading u64 by `bincode-fork`. Only nonempty sorted rows of
nonzero amounts with matching usage rows may follow. Old records
without reservations re-encode identically. An older binary cannot
read the extension. There is no new #115 file format.

## Offline reproduction

From the repository root with the pinned read-only capture and vendored
dependencies. Linux x86-64, Python 3.12 and Rust 1.95.0.

```sh
p=research/work-items/RE-010-i11358-reserve-weight
(cd "$p" && sha256sum -c MANIFEST.sha256)
unshare -Urn python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
unshare -Urn bash -ec '
  ip link set lo up
  test_node() {
    cargo +1.95.0 test --offline --locked --message-format short \
      --manifest-path src/hl-node/Cargo.toml "$@"
  }
  test_node --lib -- reserve_weight --test-threads=1
  test_node --test activation_fee --test deposit_votes --test perp_orders \
    --test trades --test info_request --test orderbook_and_spot_api \
    --test block_actions --test state_file_start -- --test-threads=2
  test_node --lib -- --test-threads=3
'
```

[Selected output and controls](offline.log) separate the standalone
runs, including an existing class test failure, from trial combinations.
The comparison covers selected logical fields. It excludes native
diagnostics, the activity index, physical map layout, full checkpoint
parity and linked code identity. The action still requires a configured
trading ledger. State-file starts read existing reservations but cannot
perform these payments. The volume calculation on such starts is still
incomplete. No gate change. A next question is how to carry the fee
routes and the withdrawable balance through a named state-file start.
