# RE-004 #3913 · Indexed credits feeding four fee volume sums

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 33442bde49da684d88d5f1572f0bed9e17e15c52. Independent MIT packet.

## Question and result

Which of the two adjacent credit words contributes to the sums over a user's
tokens? Given the same tracker and address, all four loops consume
`TokenCredits.extra`. Increasing only `credited` leaves the numeric sum
unchanged, even though inserting a new token can change the representation.
This joins the [indexed writers](../RE-004-node115-indexed-fee-credit/README.md)
to four consumers through both storage layouts. Earlier studies describe
[stake](../RE-004-node115-stake-delta/README.md),
[referral volume](../RE-004-node115-referral-volume/README.md) and the
[registration iterator](../RE-010-node115-referral-code-source/volume-tree/README.md).
The new check tests the common field binding across these separate studies.

## Observations

All addresses below are hex ELF VAs. Both writers form tracker +b0,
call 4717c50 and take row +a0 into 3cd7aa0 then 3f14bc0. The latter returns
base +56*i +8 for a deque slot and node +48*i for a tree slot. The addition
stores through [rax] at 3c1a4d4 and [rax+8] at 3c1a340. Thus the second
store would correspond to deque pair +16 or tree value +8.

| Reader FDE start | Call 4716f00 on +b0 | Row +a0 | Pair +8 | Call 37c6220 | Common qword load |
|---|---|---|---|---|---|
| 3c154d0 | 3c155e8 | 3c15603 | 3c15718 | 3c15723 | 3c15735 |
| 3c15810 | 3c15830 | 3c1583d | 3c15976 | 3c15993 | 3c1599d |
| 3c17390 | 3c173a8 | 3c173cc | 3c174f9 | 3c17513 | 3c1751d |
| 3c193d0 | 3c1946e | 3c1947c | 3c195c7 | 3c19573 | 3c195d0 |

The first split compares zero against the map word. The others negate it.
Signed overflow singles out 1<<63. Each JNO arm advances 56 bytes per pair.
The tree iterator returns RDX = RSI + 48*RCX at 37c63fb..37c6406.
Both paths reach a load from [rdx] followed by an add and carry branch.
The last two consumers compare the shifted total against 9502f8 (unsigned
above skips the rate load) and the unshifted total against f4240 (unsigned
at least branches onward), respectively.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, make doctor and make verify passed. Replay commands below. Rust 1.95.0 with two Cargo jobs, locked offline child build. Existing anyhow and chrono warnings. Python 3.12.3, Capstone 5.0.7 and pyelftools.
- Proof of change: Eight indexed FDEs checked against actual .eh_frame PC-relative starts, ranges and CIE pointers. Four independently corrupted pair displacements redirect to the secondary lane and fail after decoding. The Rust adapter uses the real child writers and lookup with 2, 64, 65 and 129 tokens, a distinct address tail, maximum secondary amounts, both sides of each cutoff and aggregate overflow.
- Runtime logs: [Compact stdout](offline.log) includes the target digest, FDEs, instruction bytes, rejected mutations and Rust results. No captured program ran.

From repository root with the #115 FDE index present run

```sh
p=research/work-items/RE-004-node115-nested-fees-015-proof
bash "$p/replay.sh" > work/015-replay.log
cmp "$p/offline.log" work/015-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Interpretation and limits

The child at src/node115-fees/indexed-credit is a separately built library
depending on the parent fees crate. The sum in probe.rs is a test adapter.
No production wiring is implied. Map and field names follow the existing
reconstruction. The CFG search verifies direct reachability with returning
calls and preserved RDX on the chosen joins. It does not solve path
predicates or prove every helper, upstream address choice, eligibility guard
or downstream outcome. The Rust probe checks sums only. In particular the
child lookup built with release --emit=obj measured 229 bytes versus the
211-byte target lookup at 4716f00. No lookup identity claim, new byte
window, normalization mask, registry membership or gate change is requested.
