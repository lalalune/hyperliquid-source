# RE-012 #11361: outcomeMeta lists the outcomes and questions that signed blocks make

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (interpreted replies); inference where labelled.
- Scope included: `outcomeMeta` over the outcomes, questions and deployers of the exchange, and how a settlement changes
  their rows.
- Scope excluded: `outcomeDeployerLimits`, `settledOutcome`, `settledQuestion`, the rest of a settlement (books,
  balances, records), the state format, and every progress gate. No byte window is registered.

Question: a decided `validatorL1Vote` registers outcomes and questions in the blocks of `hl-node`
([ledger packet](../RE-010-node115-outcome-registration-ledger/README.md)). What does `outcomeMeta` of #115 show then?

## What #115 does

**When.** A request does not read the exchange. It takes a stored reply (`0x2976327`, `0x29d2af0`). The handler makes the first
one when it starts (`0x2cb8ff4`, `0x2aed9d1`). A loop (`0x2a6a7e0`) then sleeps 10.0 seconds, makes the next one and stores it. So
the reply can be older than the exchange by those ten seconds. In the runs a request before the next refresh gets the old reply.

**Which rows.** The projection `0x2b91db0` reads three containers of the exchange and one number. For an outcome it also reads the
tokens, the pairs and the outcome of a token.

| Key | Exchange | Order | Left out |
| --- | --- | --- | --- |
| `outcomes` | rows at +0x170 | as stored | an outcome whose two tokens do not have one pair each with the same quote token |
| `questions` | rows at +0x1b8 | as stored | none, also if its fallback or named outcomes are gone |
| `deployers` | map at +0x218 | by address | none, also a deactivated one |
| `feeScale` | double at +0x248 | | the member, if the 64 bits are 0 |

- **Order.** Both row lists are in the order in which the rows were made. `0x3c05bf0` settles an outcome. It removes its row
  (`0x4716070`), and `0x3ed3fd0` puts the last row in the free place. After the settlement of outcome 1 of five the reply lists 0, 4, 2, 3.
  Questions move the same way (`0x47161b0`). The only direct calls of both removals are in `0x3c05bf0`.
- **An outcome** (`0x2c80a40`): `quoteToken` is the name of the quote token (`0x421b2e0`). Token 0 is `USDC` whatever its row says. A
  quote token that is itself a side of an outcome is `+` and ten times the outcome plus the side. `sideSpecs` are the two stored
  names. `deployerFeeScale` is the double at +0x70 of the row, left out if its bits are 0. The fallback of a question is listed like
  any other outcome.
- **The owner.** `venue` is the name of the deployer, if the byte at +0x78 is 1 and the address at +0x79 is in the map. An address that
  is not there gives no `venue` and no error. The bytes 0 and 2 give none. A deactivated deployer still gives its name.
- **A question** (`0x229b520`): `namedOutcomes` is the set at +0x38, those that are left. `settledNamedOutcomes` is the set at +0x50.
  A settlement moves an outcome from the first to the second. The settlement of the fallback removes the question.
- **A deployer** (`0x2374fc0`): `deactivated` is the inverse of the byte at +0x4c. `subDeployers` has each permission of its map, also
  with an empty list. `0x420e470` asks the same map and the same byte whether an address is an active deployer. Two of its six direct
  calls are in the stake requirement (`0x2c58ddf`) and in the abstraction actions (`0x2c76cc2`). In the runs it takes those that the
  reply lists without `deactivated`, and no other.
- **Units.** Both scales are printed as they are stored, rounded to ten decimals, `0.3333333333` for a third. They are no percentage.
  A negative zero and a value that rounds to zero are printed as `0.0`.
- **Failed lookups.** A token or a pair past the last row panics (`0x1680c10`, `0x1680cbf`). None of the votes here leaves such a state.
- **Not read:** the pause at +0x2a8 and the counters at +0x238, +0x240 and +0x250 to +0x288. [meta.txt](meta.txt) lists every word that was.

## The runs (`meta.py`)

Each reply runs from the loop, resumed before the first poll of its query, to the body: `0x2a6a660`, `0x29780e0`, `0x29d3de0`, the closure
`0x2a389f0`, `0x2b91db0`, the store, then `0x29d2af0` and the reply selector `0x2f00c30`. After it the exchange has the same bytes, both locks
are free and the reply before is dropped.

- [states.jsonl](states.jsonl): 101 states of 60 cases with their bodies, or `null` where #115 panics. 55 cases are laid out in memory, those
  with deployers in the four forms of a map. For these `active` has the addresses that `0x420e470` takes. Five cases were made by #115:
  23 votes through the apply step `0x2913750`, and 18 settlements through `0x3c05bf0`. Settled outcomes are thus reached with the code
  that moves the rows, but not through a settlement action, whose other steps did not run.
- [votes.jsonl](votes.jsonl): the replies after each of the 182 votes of the [ledger packet](../RE-010-node115-outcome-registration-ledger/README.md),
  with outcomes that start at 0 instead of 10. The first line has the 16 different bodies.
- A short model in Python gives the same rows for every state.

## Implementation

- `src/hl-node/src/http_server/vote_replies.rs`: `outcome_meta` projects the outcomes, the spot pairs and the token names. The existing
  writer of `info-api` prints them. Before, the reply was always that of an exchange without outcomes. If the deployment inputs
  have an active outcome deployer, the reply is the local error, as its venue and sub-deployers are not kept.
- `src/hl-node/src/l1_votes/outcomes.rs`: `Outcomes::listed` gives the rows only where their order and the settled outcomes are known.
  Each outcome gets the next number (+0x238), so if no number is missing, none was settled.
- The formats of `ledgers.bin` and of a checkpoint are not changed.

`hl-node` does not give all bodies of `states.jsonl`. The test counts what it does with each state:

| States | Reply of `hl-node` |
| --- | --- |
| 53 | the body of #115 |
| 15 | a body without the `feeScale` (14 states) or without the only deployer, a deactivated one (1 state). The test takes this member from the vector and compares the rest |
| 33 | a local error ([limits](#limits)). In 2 of these states #115 panics |

So the vectors with deployers and with a fee scale show what #115 does. They are no check of `hl-node` in these two members. The 182
replies of `votes.jsonl` are all given by `hl-node` itself.

## Reproduce

Python 3 without other packages, and rustc/cargo 1.95.0. The ELF is read as data and its instructions are
interpreted; nothing of it is executed.

```sh
p=research/work-items/RE-012-i11361-outcome-meta-live
python3 -B $p/meta.py       # recomputes states.jsonl, votes.jsonl and meta.txt, about 25 s
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- \
    outcomes_are_listed the_reply_ a_settled_outcome an_outcome_that_is_gone
bash $p/controls.sh         # one source fault at a time; each must fail a test
```

[offline.log](offline.log) has the output of these commands. `meta.txt` also lists the stand-ins and 17 one-byte changes of the target, each
of which changes a reply or the answer of `0x420e470`. The tests encode and decode the ledger before they compare. They ask over
loopback HTTP after each of three votes for each of seven operations in signed blocks, and after a restart. In four more
states, of which a part is not known, they get an error.

## Limits

- Outside the tests nothing gives an engine a vote tracker, outcome markets and their counters. So a fresh node refuses these votes
  and answers as before. The replies change in the blocks of an engine that was seeded, or that reads such a checkpoint.
- `hl-node` answers from the state at the time of the request. #115 shows the same up to about ten seconds later. Which of the two replies a
  node of #115 gives in between depends on when it was started.
- `hl-node` keeps neither the order of the rows after a settlement nor the settled outcomes of a question. Its blocks take no settlement,
  but a seeded state can come from after one. It also does not keep the venue and the sub-deployers of a deployer. Where it can tell that
  something is missing, the reply is a local error, status 500:

  | `outcomeMeta: ...` | When |
  | --- | --- |
  | `which outcomes were settled is not known` | an outcome number is missing, and there is a question or more than one outcome. Also if there is a question but no counters, as in a checkpoint from before them, because a missing last number is then not seen |
  | `the venue of a deployer is not known` | the deployment inputs have an active outcome deployer, or an outcome belongs to a deployer |
  | `the spot pairs are not known` | there are outcomes, but the engine has no spot market |
  | `the outcome of a spot token is not known` | the spot market has a token of an outcome that the engine was not given |
  | `the quote token is a side of an outcome` | #115 writes the name with `+`. No block of `hl-node` makes such an outcome |
  | `a token of an outcome has no row`, `a listed pair has no row` | #115 panics |
  | `a quote token has no row`, `a stored text is not UTF-8` | only in a damaged ledger |

- `hl-node` cannot tell of a deactivated deployer or of the fee scale, nor of an active deployer if the deployment inputs were not given or
  lack it. If the exchange of a seeded state has one of these, the reply has status 200 without it. The blocks of `hl-node` refuse the actions that
  make them.
- `0x6355830`, `0x635a7a0`, `0x635de30`, `memcpy`, `memset`, `memcmp`, the clock and the pause of the loop (`0x2a90a50`) are answered by Python. For the
  votes also the events, the alert and the list of the holders, as in the ledger packet. Its pin of the packet before it is
  older than `e55eb21735`, which only added three states there. `meta.py` pins both files as they are.
- That the containers are index maps, and the names of the fields, are inferences from the reads and the reply keys.
- Next: keep the order of the rows and the settled outcomes when a settlement can run in blocks.
