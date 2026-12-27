# RE-010 #11358 · Approval of a builder with positions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1975fae88d4fcb3ed71dee77396896fe713c060f. Component `exchange`
and the offline block handler. Addresses are ELF VAs.

## Question

A nonzero fee requires a builder account value of at least 100,000,000
in six-decimal units. The [earlier integration](../RE-010-i3929-approve-builder-fee/README.md)
compared cash and refused the block if the builder held a position.
Which value reaches the comparison, and what does the writer store?

## Observation

[verify.py](verify.py) follows 0x55f43a0..0x55f457f from its entry. The
first DEX row comes from exchange +0x7c8 after the count check at +0x7d0.
The lookup at 0x55f4412 takes the **builder** key. The indirect call
at 0x55f4450 uses slot 0x64e6d20 for 0x3beb980, with EDX and ECX both
one. The account fold includes isolated positions, with direct-divisor
mode at 0x448b800. The first signed word is compared at 0x55f4456 to
99,999,999. At or below it the result is 0x138, with no approval written.
Above it, slot 0x64e7e90 reaches 0x3c1a510 and returns 0x1a2 for the
initially empty approvals used here. A zero fee takes the direct route
to this writer, bypassing the DEX summary.

The value starts with cash. The contribution of a cross position is
signed size times mark. An isolated position adds its raw balance too,
even at zero size. Each contribution is added in key order with signed
saturation. The price row at clearinghouse +0x148 has stride 96. Its +32
word supplies the mark. In the live exchange reconstruction this array is
named `oracle_prices` and is populated from `market.mark_px` by
`perp_ledger.rs`. The reference price at +0 is distinct.

| Cash | Position | Value | Result |
| ---: | --- | ---: | --- |
| 99,999,960 | Long 3 at 13 | 99,999,999 | 0x138 |
| 99,999,961 | Long 3 at 13 | 100,000,000 | Approval 7 |
| 100,000,033 | Short 2 at 17 | 99,999,999 | 0x138 |
| 99,999,925 | Isolated long 2 at 11 with 53 raw | 100,000,000 | Approval 7 |

Two cases start at the signed maximum. Adding 10 first reports overflow
at Location 0x64765b8 and caps the sum. The second position takes it down
to 99,999,999. Reversing the positions gives 100,000,009 and succeeds.
A single clamp after summing the rows would not reproduce both results.

[cases.tsv](cases.tsv) uses rows of mode, leverage, raw isolated balance,
signed size, mark and reference price, ordered by asset index. The dash
in the value column means the gate skipped the calculation. The verifier
checks both the returned tag and the fee indexed by the caller and builder.
It also checks that the original positions, prices and balances survive.

## Rust implementation and replay

The [user and system handlers](../RE-010-builder-approval-115/README.md)
call this gate at 0x55338e0 and 0x55212ec. The verifier decodes both
handlers and checks their call destinations. The Rust signed-action step
and CoreWriter action 12 now use one `approve_builder` function. Their
text and unsigned-word guards remain in the respective callers.
`builder_value` iterates the first DEX's live positions and uses the
existing `vaults::amount::base_entry_amount` for each entry. The loop
uses saturating addition and only the signed account value. It does
not subtract resting-order margin.

At 0x448b810 and 0x448b821 an out-of-range mark or signed product
stops at 0x448b928 before the writer. A real zero mark passes the first
check. `PerpLedger::with_exchange` represents an out-of-range mark as
zero. The approval check consults the original market in that case to
avoid accepting an invalid price as zero. In Rust those stops refuse
the block. The ordinary insufficient-value result rejects one action.

[The block test](../../../src/hl-node/src/block_actions/tests/builder_fees.rs)
exercises all 38 rows, checks the unchanged cash balance and the
approval map after a ledger reload, and compares the recomputed values
when a fee was requested. The range test separately checks the valid
zero and the two refusal paths. The first failing regression on the
reference source used the outcome and stored-fee checks, before the
post-reload account-value comparison was added.

From the repository root on Linux x86-64 with a read-only #115 capture,
Python 3.12 and Rust 1.95.0, run

```sh
p=research/work-items/RE-010-i11358-builder-value
sha256sum -c "$p/MANIFEST.sha256"
unshare -Urn python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
unshare -Urn bash -ec 'ip link set lo up
  export TMPDIR=$(mktemp -d /dev/shm/approvals-XXXXXX)
  cargo +1.95.0 test --offline --locked --message-format short --manifest-path src/hl-node/Cargo.toml --lib -- builder_fees:: approvals_are_refused
  cargo +1.95.0 test --offline --locked --message-format short --manifest-path src/hl-node/Cargo.toml --test evm_l1_effects_115'
```

The EVM tests use a private loopback device. The position cases enter
the offline block plan. The EVM suite separately checks the system
caller with funded and underfunded builders. No live protocol calls
or external state are needed.

[The replay log](offline.log) includes the original refusal, target
controls and Rust test results. The controls change the threshold by
one, exchange the mark and reference prices, and exclude isolated
rows. Four local Rust changes check cash only, drop the isolated
offset, reverse the accumulation order or require strict excess.

## Limits

The inputs are synthetic first-DEX accounts with up to four positions.
The original text parser, signing and nonce admission, approval-count
limit, and other DEXes are outside this comparison. The gate, lookup,
position calculations and approval writer are interpreted. The existing
interpreter serves allocation and libc calls. The overflow reporter
records the location argument and returns. The range controls stop at
the unwrap entry. The harness uses a private copy of the
writable static data. It never executes or changes the capture.

No code window or progress gate is claimed. The next question is whether
multiple actions that change the same position and then approve a builder
in a single block see the updated value in both implementations.
