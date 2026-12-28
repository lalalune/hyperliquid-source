# RE-010 #3912 · Exchange receivers in the global vote executors

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base a31ed3c9de2. Static disassembly and instruction interpretation
only. The reconstructed Rust tests use synthetic users and balances.

## Which side of the vote boundary holds the state?

The [exchange review](../RE-010-node115-exchange-binary-inventory/review.tsv)
calls 17 open action-wire candidates Exchange methods. Recheck them with
the [assets argument analysis](../RE-001-node115-assets-binary-inventory/state.py)
and two independently identifiable fields. [receivers.log](receivers.log)
records the extents, raw body digests, direct executor calls, field accesses
and layout substitutions. No mask is applied.

The writers at 0x5480950 and 0x5481900 pass the literal Books with the
address at +0x3ad8 or +0x4648, and initial_usdc_evm_system_balance with
the word at +0x4268 or +0x4dd8. The latter field name is explicit.
The reading of Books as [spot books](../RE-009-state-encoder-layout-115/)
is inferred. Both sit past the end of Locus in either layout.

| Field used in receiver | 0x28cd7a0 | 0x538cd30 | 0x5397b50 |
| --- | --- | --- | --- |
| Compare initial balance on transfer | 0x2bfd360 | 0x54e9610 | 0x54e6510 |
| Read both words at Books +8 and +16 | 0x2c52d30 | 0x55c3680 | 0x55c3ea0 |
| Read and write initial balance in BB(l) | 0x2c552f0 | 0x55c8120 | 0x55c86c0 |
| Read initial balance in BB(d) | 0x2c70160 | 0x55ffc90 | 0x5600b00 |

Each executor hands its rdx unchanged to rsi. Each callee itself uses
the corresponding fields through that receiver. The data-flow analysis
unions possibilities at control-flow joins. These are [R4](../RE-001-node115-ownership-rules/rules.md)
probable based on the receiver fields. The file spot_meta.rs alone
previously suggested assets. There is no symbol proof. The mismatching
[0x55c86c0 window](../RE-004-node115-usdc-evm-contract-55c86c0/)
already has a registry entry outside this inventory. Leave it unchanged.
The other 11 resolve 57,770 bytes of uncertainty in the action-wire list.

Three candidates read only up to +0xb9a or +0x170a in this test, still
within Locus. Three others have a request switch without these direct
accesses. This test leaves all six open. It does not settle indirect
callers or assert that no other callers exist.

## What does BB(l) change?

The [selector map](../RE-010-i3912-voteexec-dispatch/) identifies outer
word 95, inner word 2^63 + 1 and the 20 bytes at +16. The three calls
start at 0x28ce56c, 0x538daf5 and 0x5398915. The [replay](contract.py)
continues through the contract setter, user maps, hold guard and
[spot balance changes](../RE-004-node115-spot-balance-apply-delta/).
It extends the earlier setter disassembly with state comparisons.
[contract.tsv](contract.tsv) includes 114 votes per executor in 72
sequences, with the special token absent, zero and one. Every executor
agrees. Three branch inversions change the result.

* A nonzero address is compared with every present token contract,
  including token zero. A duplicate takes precedence over an existing
  initial balance. The two static messages have the same tag 0xee.
* The system account is twenty 0x22 bytes when token zero is special,
  otherwise 0x20 followed by 19 zeros. A successful set writes the
  address and extra byte 0xfe to token zero, debits the system total,
  credits that total to the zero address and credits 2^63−1 to the
  system. The initial balance becomes 2^63−1. The interpretation of
  0xfe as signed extra decimals −2 follows the token metadata layout.
* The zero address is an unset request. The guard at 0x3bf50b6 requires
  hold + initial to fit u64 and stay at or below total. Success debits
  initial and clears the initial word. The contract metadata survives.
  Sequence 33034 shows the same contract still rejected after unset
  and a different one accepted. The saturation reports at 0x6487478
  and 0x6487460 identify hold subtraction and total addition in order.
* BB(b), inner word 2^63 + 5, clears the 32 bytes at +0x37b8 or +0x4328.
  [reset.log](reset.log) covers 18 whole-buffer checks with both latch
  values. The Rust projection uses the four existing high_water words.

The harness uses the [same interpreter hooks](../RE-010-i3912-global-hl-only-perps-115/)
for memory operations, allocation and hash seeds, models the completed
lazy initialization flag at 0x64fd9a8, and records calls to 0x4524e40
without running the event logger. Both users and the system record
already exist. Contract replay compares the Exchange buffer outside
the permitted writes, both metadata rows, selected balance words and
holder keys. Rust projects token zero balances, record membership and
holder membership. It does not reproduce map storage, event delivery or
holder ordering. Supply this state before replay. Missing user creation,
an empty token list panic, tree balances and unwinding are outside the
comparison. No compiled-body, registry, full-node or identity credit.

## How do BB(i) and BB(d) use the same map?

The earlier [reader comparison](../RE-010-i3912-vote-body-order-115/)
shows BB(i) input ordering and duplicate refusal. The executor reads the
native map at vote +8. [held.py](held.py) interprets 24 inputs in each
executor with a straight ring and with a rotated ring and the latch set.
All 144 votes agree on status and map effects. [held.tsv](held.tsv)
preserves the three result words at +8 separately.

At 0x28d5819 the limit is 922337203685477580, rejected inclusively.
The handler validates the entire map before touching held amounts.
At 0x28d5929 the stored detail comes from r15, which 0x28d5835 sets
to the last accepted amount. Before any accepted row it contains the vote
pointer. [Moving the vote](held.log) changes that word in A. The first
refusal in B and C stores the interpreter's incoming r12 marker instead.
Rust uses None for this unstable detail. No result word is masked in the
table. The two inverted jumps affect validation and underflow separately.

At 0x28d6778 the receiver is Exchange +0x3780, called put in the
[USDC check](../RE-011-i3918-usdc-check/). It is +0x42f0 in C. A
missing key enters with amount zero. Subtraction saturates at zero
and calls 0x4524e40 with Location 0x6487478 on underflow. Entries
remain even at zero. Outputs with 64, 65 and 128 keys use a ring,
a height-one tree and a height-two tree. The Rust test starts at
SignedBody for both formats, checks the resulting map, and compares
underflow counts separately from the dispatcher return.

[release.py](release.py) follows the BB(d) arm from the three entries.
The latch at +0x37da bypasses the comparison. The check sees zero for
the sends of this block. Without a token or contract its real result
word is 2. An extra-decimals byte of 3 gives result 3. All three
routes leave the held map intact. To isolate the remaining branch
the replay supplies comparison words 0, 1 and 2 at the calls in
[receivers.log](receivers.log). Only 1 drains the map. For every
attempt the interpreter checks the map is already empty, token zero,
the sender, recipient, amount, and the other observed request constants.
A zero amount is still sent. A native transfer with the spot-disabled
flag returns 0x108. A second run supplies alternating 0x154 and 0x1a2
responses. Neither refusal stops the next attempt or restores a row.
All 168 vote statuses are 0x1a2. [release.tsv](release.tsv) distinguishes
real comparison inputs and numeric substitutes and names the transfer mode.

The [Rust replay](rust-held.log) checks these two arms in addition to
the contract and reset votes. For BB(d), apply_global handles the
no-payment cases identifiable from the latch and token metadata.
A valid contract with the latch clear requires release_held_usdc with
a supplied comparison and spot-transfer handler. The ordinary entry
returns Unsupported there. No live EVM comparison, successful native
transfer settlement, network operation or full-node integration is
claimed. All state inputs are synthetic. The table covers ring inputs,
including the transition to tree storage during application.

## Six remaining receivers, rechecked from 7737b783735

The first test above still reports six negative results. Two different
checks resolve them with probable confidence, using the same #115 digest.
Neither the placement of the functions nor the owner of a caller decides.

### HIP-3 deployment

[Annotation replay](annotation.log) starts at each of the three entries,
following [selector 15](../RE-010-node115-exchange-annotation/) through
the [deployment switches](../RE-001-i11362-w12-deploy-dispatch-owner/).
The name at 0x459810 is PerpDexs. The two Exchange writers pair it with
+0x3ac0 at 0x5480d89 and +0x4630 at 0x5481d39. The corresponding
Clearinghouses offset is +0x7c0 or +0x1330.

| Entry | Table | Call through 0x64e6b10 | PerpDexs |
| --- | --- | --- | --- |
| 0x2c47660 | 0x60a7a8 | 0x2c4b6e6 | +0x3ac0 |
| 0x55aca20 | 0x926c08 | 0x55b0a83 | +0x4630 |
| 0x55b2720 | 0x92729c | 0x55b6783 | +0x3ac0 |

Each success passes the registry to 0x446aef0 and the PerpDexs address
with index 1 to [0x42017d0](../RE-007-node115-dex-registry-logic-byte-matches/).
The synthetic DEX lists abc:B, abc:A and abc:C in that order. The only
changed ring is in its second DEX record at +0x1e0. Its new 120-byte
entry holds key 10000, 10001 or 10002, both text values and the time.
BTC and abc:D never enter the mutable accessor. The two vectors coexist
in each test. Replacing just the add immediate in the interpreter redirects
the write to the other vector in all three cases. This checks a single
arm, with the existing replay allocator, comparison and runtime hooks.
It does not establish all arms or native execution.

### Transfer through a helper

[Pointer copies](forward.log) connect the three other entries to the
transfer methods above. Each passes rdi at two direct calls, the helper
passes that same value in rsi, and the transfer compares the balance via
rdx. These are the downward chains of R4. The spot_meta.rs lines travel.
The earlier [order bracket](../RE-001-node115-open-lead-rulings/rulings.tsv)
does not establish the receiver.

| Entry | Helper | Transfer | Balance comparison |
| --- | --- | --- | --- |
| 0x2c25160 | 0x2c219d0 | 0x2bfd360 | 0x2bfdb2d |
| 0x555ad20 | 0x5553c80 | 0x54e9610 | 0x54e9ddd |
| 0x555bee0 | 0x5554170 | 0x54e6510 | 0x54e6cdd |

[forward.py](forward.py) intersects full register and fixed stack-slot
copies at ordinary control-flow joins. It assumes SysV register preservation
and private spill slots, excluding unwinding and indirect alias writes.
It rejects indirect jumps and checks for taken addresses in the scan.
Removing one recorded copy per body breaks the corresponding data flow
nine times. This is a static argument about the receiver, without a claim
that all paths are feasible or that the source symbols are known.

## Which DD labels reach the borrow-lend operations?

Starting at d46a8c117a4, [bole.py](bole.py) reads the [#115 writer
corpus](../RE-005-node115-global-votes/records.tsv) with the instruction
interpreter at 0x38d96c0. It takes the scalar values and key names from
each named input, then compares the resulting memory for both named and
array records. The [log](bole.log) covers 184 inputs and all 18 labels.
The comparison follows the reader's string pointers, ignores padding and
absent payloads, and checks the option tags. It uses the existing
[reader hooks](../RE-010-i3912-written-action-bodies/), selector zero,
an initialized scalar CPU feature cache and an eight million step limit.

* DD.r holds four optional caps from +0. Its b tag gives word 0 or 1,
  even for the corpus rows originally constructed with word 3. Mp goes
  to +0xb8 (lower), mp to +0xd0 (upper). DD.btp uses p for lower and P
  for upper. See [reserve fields](../RE-010-node115-reserve-vote-text/).
* DD.rl puts pmdl, pmln, ubgln and ubuln in four tagged options from +8.
  The nonzero periods pmbm, ubglm and ubulm follow at +72, +80 and +88.
  This differs from [the order in which the vote changes the limits](../RE-010-node115-set-bole-votes/).
* DD.adl is word 18 with t at +8 and w at +16. DD.ri is word 19 with
  t at +8 and s at +16. The latter byte is zero for borrow and one for
  supply, opposite to the [reset operation's flag](../RE-010-node115-set-bole-reset-index/).

The [earlier write-off replay](../RE-010-node115-set-bole-adl/) inferred
the name from the effect. Here each of 25 distinct inputs per encoding
goes through the body reader. Its complete 24 bytes replace the
synthetic vote in that replay. All 57 rows, their reserve and user
changes, and the invalid-token checks agree in 690 runs per encoding.
The calls through 0x64e6bc0 at 0x28d6066, 0x53950f8 and 0x539ff18 reach
0x369be70 with state +0x670, token and amount in rsi, rdx and rcx.
The [type review](../RE-001-node115-ownership-rules/types.tsv) leaves
BolePool undecided. No new ownership claim follows.

The [Rust projection](../../../src/exchange/src/set_bole.rs) routes a
decoded global vote to SetBole, ReserveVote or TestnetAction. The existing
[settings](../../../src/exchange/tests/set_bole.rs),
[reserves](../../../src/exchange/tests/reserve_vote.rs) and
[write-off and reset](../../../src/exchange/tests/set_bole_reset_index.rs)
tests now check both encodings and reject truncated bodies for 1,018
fixture rows. They compare projected inputs before applying the existing
state checks. The [focused log](rust-bole.log) omits dependency warnings.
The testnet path ends at the arguments to the user operation. The
projection needs caller-supplied borrow-lend state and does not wire an
absent pool into Exchange::apply_global. No byte-match or gate change.

## Reproduction

Run from the repository root. The assets scan caches its digest-bound
decode in work/. The Rust integration test decodes both container modes.

```sh
p=research/work-items/RE-010-i3912-exchange-receivers-115
python3 -B "$p/receivers.py" | diff - "$p/receivers.log"
python3 -B "$p/bole.py" | diff - "$p/bole.log"
python3 -B "$p/annotation.py" | diff - "$p/annotation.log"
python3 -B "$p/forward.py" | diff - "$p/forward.log"
python3 -B "$p/contract.py" | diff - "$p/contract.log"
python3 -B "$p/reset.py" | diff - "$p/reset.log"
python3 -B "$p/held.py" | diff - "$p/held.log"
python3 -B "$p/release.py" | diff - "$p/release.log"
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline --test global_usdc_contract_115 --test set_bole --test set_bole_reset_index --test reserve_vote
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
