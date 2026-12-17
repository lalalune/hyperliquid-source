# RE-011 · #3917 · Upper bridge residuals

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2fb4473e1a`. The [mapped inventory](../RE-011-node115-bridge-mapped-inventory/inventory.tsv)
has 19 rows with `in_bracketed=1` and start VA at least 0x3000000.
They span 19,967 B. This is a fixed set of leads from that inventory.
The older [readiness](../RE-001-node115-identity-readiness/readiness.json)
snapshot counts a different set of nine across both halves.

## Findings

| Witness category | FDEs | Bytes | Starts |
| --- | ---: | ---: | --- |
| Deposit decision, registered | 1 | 682 | 0x3f0e670 |
| Withdrawal signature paths, uncompared | 2 | 1,857 | 0x43523d0, 0x44d5f70 |
| Other tracker fields and quorum | 7 | 5,560 | 0x367e9f0, 0x367f100, 0x367f830, 0x3681470, 0x3686fc0, 0x3f0e380, 0x3f0e460 |
| Staking, clearinghouse, event context, digest and EMA callers | 5 | 4,002 | 0x3689390, 0x4353110, 0x44e6af0, 0x4de1d80, 0x4de2150 |
| Caller pinned, ownership unresolved | 4 | 7,866 | 0x36879a0, 0x3688520, 0x4de1990, 0x4de2560 |

At the base, three of 19 had registrations. These are the
[deposit decision](../RE-011-i3917-bridge-deposit-decision/), the
l1-shared quorum at 0x3686fc0 and the bridge-labelled 0x4353110.
The latter has a clearinghouse caller with a Location from
`l1/src/clearinghouse/impl_first_dex.rs` line 57. This raises an
attribution question. A shared use alone cannot settle ownership.
No registry edits, new matches or gate changes here.

## Observations and inferences

* Both deposit handler calls reach the same wrapper. The verifier
  rebuilds its Rust source twice and checks the eight RELA destinations.
* The [withdrawal signature handler](../RE-010-node115-withdrawal-signatures/)
  calls 0x368acd0 at 0x44d7765. Its call at 0x368b33c to 0x43523d0
  immediately precedes a comparison of RAX with 2,199 and an unsigned
  above branch to 0x368ade1. This identifies the candidate count used
  by the outstanding-vote guard. The linked handler analysis explains
  why both successful lookups bypass this creation guard in valid state.
  The static edge establishes a compiled path only. The precise filter
  remains open.
* The Bridge2 pretty JSON path enters 0x44f4a00 from 0x44d2924.
  Its 21-byte key is `withdrawal_signatures`. The path through
  0x3684520, 0x4648ac0 and 0x4626710 reaches 0x3681d00. Both
  0x3677450 and the route through 0x465b330 and 0x4623370 reach
  0x44d5f70. It references `destination` and `usd`. The two edges
  distinguish this vote writer from a similar user-address writer.
* The four neighboring MessagePack serializers have separate field
  paths. The staking writer reaches 0x367e9f0 via `jvt`. The `lhvt`
  path through the writer containing `highest_quorum_height` reaches
  0x367f100 and 0x367f830 from the same 0x418a200. Both branches under
  `validator_l1_vote_tracker` reach 0x3681470 through 0x41bdc40.
  The constructor and vote wrapper at 0x3f0e380 and 0x3f0e460 share
  the caller that supplies `l1_vote_tracker`. The latter wrapper goes
  through 0x368eeb0 to the shared quorum.
* A jailing.rs line 199 Location in the caller of 0x3689390 agrees with
  [staking removal](../RE-008-node115-staking-jailing/). The other three
  external contexts use the pinned callers in the
  [event-context](../RE-005-node115-event-context-id/),
  [digest store](../RE-008-digest-quorum-store-115/) and
  [EMA](../RE-008-node115-ema-first-query-wrapper/) packets.
* The last four leads have instruction and FDE evidence for callers only.
  No exhaustive xref search or unique source ownership is claimed.
  Next compare the withdrawal count predicate against its deposit sibling.

## Reproduction

Run at repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and the deposit probe's cached dependencies.

```sh
p=research/work-items/RE-011-i3917-bridge-upper-residuals
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes 55 distinct E8/E9 sites decoded from
caller FDE starts, their raw bytes and targets, eight literal pointers and
lengths, two relocated Locations and the live overlap check. Every redirected
edge was rejected. Static analysis only. No captured program ran.
