# RE-010 #11358 · When does a perpetual balance pay a spot fee?

The old handler refused a block whenever a spot hold failed and the
sender had a perpetual account. Node #115 can reject just that request,
use the next quote, or fund the fee from the main clearinghouse. A failed
charge can leave a completed class transfer visible.

- Component `exchange`, with the spot clearinghouse and the L1 queue.
- Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference `7b14c9361d4da4ecbc3acf4462fbe41c904d7a17`.
- Observations below are from the instruction interpreter on synthetic
  state. Names of fields and the Rust mapping are interpretations.

## Observations

Addresses are ELF VAs. The spot cases enter at 0x2c00460 and the queue
requests at 0x2bfd360. The second body ends at 0x2c0045a. Both routes
reach the same three functions, with these direct calls.

| Operation | Spot caller | Queue caller | Destination and end, exclusive |
| --- | --- | --- | --- |
| Select fee | 0x2bfdea2 | 0x2bfff48 | 0x2bfc4e0..0x2bfcecd |
| Transfer to spot | 0x2bfdf48 | 0x2bff869 | 0x2a82ea0..0x2a83955 |
| Charge | 0x2bfdfc7 | 0x2bff942 | 0x2bfbe20..0x2bfc4d2 |

The [selector](../RE-004-i3908-pair23-A-spot/README.md) tries the
perpetual collateral of each candidate before a later quote. The DEX
at exchange +0x7c8 has stride 0x510, PDI at +0x50, token at +0x58,
and the main niche at +0x378. The call through 0x64e5078 reaches
0x446bdd0. At 0x2bfcbf3 the comparison and branch `4c39f072a8`
skip a strictly smaller amount. The threshold is the full converted
fee rounded up in hundreds, excluding principal and ignoring any
partial spot cover. Charges use the original number of token units.

For example, sending 100,000,000 USDC units with 199,999,999 on
spot and a 1,000,000-unit fee in the perpetual ledger still requires
all 1,000,000. A reserve of one takes the available balance below the
threshold. Without that reserve, the sender and aggregate both lose
1,000,000. The 100,000,000 units credited to spot pay the fee, the
principal goes separately to the recipient, and the two cumulative
ledger changes are -200 and +100 cents. A vault with +0xb7 clear gets
0x15 before either debit. An ordinary failed selection returns 0x105.
For a zero PURR send a later quote can pay if the first DEX falls short.

The queue cases reuse `hype_none_quote_poor` from
[RE-011](../RE-011-i3918-l1-to-evm-queues/README.md). For a separate
payer, RDX at 0x2bfff48 points to the payer (stack +0x3c0), but RCX
at 0x2bff869 points to the sender (stack +0x330). The latter call
uses direction 1. Moving one unit between the two starting balances
distinguishes the branches.

| Sender | Other payer | Tag | Effect with a fee of 500 |
| ---: | ---: | --- | --- |
| 500 | 499 | 0x105 | Selection fails, no transfer |
| 499 | 500 | 0x34 | The sender cannot withdraw |
| 500 | 500 | 0x105 | The sender gets 50,000 on spot, the payer gets an empty token row, and the queue remains empty |
| 900 | 500 | 0x105 | The same transfer leaves the sender with 400 on the DEX |

With implicit or explicit self-payment, 500 suffices and exactly one
row is queued. `queue.tsv` records both perpetual balances, net deposit,
the spot changes, fee map, remaining amounts and queue entry. `cases.tsv`
records the two spot accounts, both user records, net deposit, perpetual
balance and fee map. The vault column is -1 for an ordinary account,
otherwise the permission byte.

## Rust comparison

`spot_send.rs` tries the main DEX only when spot cannot fund the
candidate and the collateral matches. In this registry PDI 0 is Main
and later rows are HIP-3. The position and reserve projection is lazy
so an unrelated position cannot prevent a successful spot payment.
`usd.rs` runs the existing `Book::transfer` directly after selection
and restores its balances and aggregate. A second admission would
apply unrelated checks. The fee and principal use the existing spot
ledger calls. `l1_to_evm.rs` keeps the original sender for the transfer.
The two block handlers use the aggregate stored by `Trading::store`.

## Reproduce

From the repository root on Linux x86-64 with the pinned capture
available read-only, Python 3.12.3 and Rust 1.95.0, use the existing
lockfile and cached inputs. The tests write only build and temporary
files. The full library suite uses an isolated loopback device.

```sh
p=research/work-items/RE-010-i11358-spot-perp-fee
sha256sum -c "$p/MANIFEST.sha256"
unshare -Urn python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
unshare -Urn bash -ec 'ip link set lo up
  export TMPDIR=$(mktemp -d /dev/shm/fee-XXXXXX)
  cargo +1.95.0 test --locked --offline --message-format short --manifest-path src/hl-node/Cargo.toml --lib -- --test-threads=4'
```

The verifier inherits the [paid-fee](../RE-004-i3908-spot-send-fee-paid/README.md)
and queue interpreters, including their allocator, libc, decimal scaler,
request cleanup and supplied spot-pair price. It builds the account and
reserve tables with the existing hash helper. No fee selection, withdrawal
quantity, class transfer or final balances are supplied to the interpreter.
No capture is executed. Five separate in-memory edits change the observed
rows, covering collateral, equality, direction at both calls and clearing
the unpaid mark.

## Why the negative controls fail

[fee_effects.py](fee_effects.py) predicts the changes from the request
inputs and the verified baseline. The verifier checks every column,
including rows that should remain identical. A different tag alone
is insufficient. All edits are private to the interpreter.

| Changed site | Requests affected | Required effect in this fixture |
| --- | ---: | --- |
| 0x2bfcbf6 | 24 of 80 | Reject equality after reserve. USDC sends lose this source of payment and PURR falls through to token 2. |
| 0x2bfcbc7 | 40 of 80 | Inverting the collateral comparison also changes the 16 ABC requests. The disallowed vault gets 0x15. Eligible ABC transfers debit one perpetual unit. |
| 0x2bfdf3c | 18 of 80 | Reversing the spot caller yields twelve 0x105 and six 0x106 outcomes. The USDC cases increase the perpetual balance and net by 1,000,000. |
| 0x2bff858 | 9 of 12 | Reversing the queue caller changes six successes to 0x106. The three affected separate-payer rows return 0x105, two retaining that status with changed balances. |
| 0x2bfc282 | 42 of 80 | Every paid row retains its tag and changes only the sender's mark from 0 to 1. |

The [discovery test](../../../tests/test_spot_perp_fee_effects_115.py) also
introduces a spurious balance, a wrong tag on an untouched request and
a changed cumulative value. Each must be rejected at the implicated
request. The previous inequality test would have accepted all three.

The [signed-block test](../../../src/hl-node/tests/class_transfer.rs)
checks a second boundary with 199,999,999 spot units. Charging just
the one-unit shortfall wrongly applies the case with 999,999 perpetual
units. Rejecting exact equality wrongly returns 0x105 at 1,000,000.
[The log](offline.log) includes both failures and the restored run.

```sh
unshare -Urn python3 -B -m unittest discover -s tests -p test_spot_perp_fee_effects_115.py -v
```

## Limits

Only the projected balances and fields in these fixtures are compared.
The class transfer's secondary value counter is not stored in this path,
as for the existing USD transfer. These cases use no open positions,
no named collateral, and no live requests. The queue test constructs the
request directly and does not establish all outer callers or persistence
across an entire block. No byte comparison, independent placement, build
identity or progress gate is claimed. Next, check a fee with a nonempty
position fold and a partially reserved sender after checkpoint reload.
