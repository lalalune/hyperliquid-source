# RE-012 #11361: /info shows halted markets, votes and templates that signed blocks change

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (interpreted replies); inference where labelled.
- Scope included: `isDelisted` for markets of the main DEX in `meta`, `allPerpMetas` and the `meta` member of
  `webData2`; `validatorL1Votes` and `outcomeTemplates` over a tracker and a table with rows.
- Scope excluded: every other member of `webData2`, `outcomeMeta` and the other outcome replies, the state
  format, and every progress gate. No byte window is registered.

Question: a decided `validatorL1Vote` halts a market or registers a template in the blocks of `hl-node`
([apply step](../RE-010-node115-l1-vote-apply/README.md), [outcomes](../RE-010-node115-l1-vote-outcome/README.md)). What do
the replies of #115 show then?

## Halted markets (`halts.py`)

`meta` (`0x297b760`), `allPerpMetas` (`0x237b7f0`) and `webData2` (`0x2b7d0a0`, call at `0x2b7e706` through the slot
`0x64e5090`) use one projection, `0x2f18a60`. Its row builder `0x2f18430` loads the root of the halted set at DEX
row +0x4c8 (`0x2f18559`), looks the global asset ID up and stores the hit at +0x39 (`0x2f18647`). It does not test the
kind of the DEX. The writer `0x2f186b0` leaves the member out when the byte is 0 (`0x2f187ee`).

- [halts.json](halts.json) has ten states of Main with both replies: no halt, the first, a middle, the last and every
  market, IDs past the last market and of another DEX, a set of two tree levels, and a created DEX whose own set has the
  ID 0. Only IDs in the set of Main count for Main.
- [halted-holdings.jsonl](halted-holdings.jsonl) has nine whole `webData2` bodies, six of them for a user with a position in
  the halted market. Each state also ran without the halt: the two bodies differ only in `isDelisted`.

## Votes (`votes.py`)

The closure `0x2a59830` of the request runs from its entry to its return, with the reader `0x2666fe0`, the collector
`0x2360db0` and the reply selector `0x2f00c30`. [votes.jsonl](votes.jsonl) has 40 trackers with 185 rows. Of the 31 that are
laid out in memory, 15 ran in each layout of a map (ring, wrapped ring, tree of one node, tree of several) and the 16 with
one expiry as a ring and a tree. Each layout that was run gave the same reply.

- **Order.** The rows are sorted by `expireTime`, the millisecond, and the sort is stable: insertion sort `0x26d1ec0` up to 20
  rows, else a merge sort (`0x4f3fc50`). Votes that expire in one millisecond stay in the order of the tracker,
  whatever their nanoseconds.
- **`expireTime`** is the time at value +0x70 in Unix milliseconds, and 0 before 1970.
- **`votes`** is `null` without a round, or with a round that has no record. Else `0x26994a0` lists the first set of the record,
  the validators. A voter that is only in the second set, the signers, is not listed.
- **`quorumReached`** is the byte at +0x7c, not the pending byte of the round.
- The collector has two copies of this code: `0x2360e2d`..`0x2360ef8` for the first row and `0x2361166`..`0x2361228` for the
  others. Every state of a round and every time was run in both places, and both copies have their own controls.
- **The order of the keys.** Nine trackers were made by the tracker `0x3691520` itself, one call per vote, eight of
  them with the votes in another order than the keys. The map it made has the order of `VoteKey` in Rust for one key of each kind that
  `hl-node` tracks. Instances of a template with one ID and other keyword maps (kinds 9, 10 and 11) are ordered pair by pair.
  `action_dispatch::l1_vote` had assumed that for `0x3d1af20`; eight maps in both forms agree.

## Templates (`votes.py`)

The closure `0x2a588d0` runs from its entry to its return, with the step `0x2ee44b0` and the writer `0x2ef49f0`.
[templates.jsonl](templates.jsonl) has five tables with 35 templates, each table in the four layouts. The rows are in the
order of the IDs. A row has the name and the description as two members, while a voted template has them as one pair.

## Implementation

- `src/hl-node/src/http_server.rs`: `main_perp_meta_snapshot` takes `isDelisted` from `PerpLedger::halted`. The three
  replies use it.
- `src/hl-node/src/http_server/vote_replies.rs`: the rows of both requests from `Ledgers::l1_votes` and `Ledgers::outcomes`,
  written by the existing writers of `info-api`. Before, both replies were always `[]`.
- A vote on `settleQuestion2` gives the local error: #115 lists its settlements in the order of a set whose compare
  (`0x38ff720`) is not known. No block of `hl-node` takes such a vote. The run is in `votes.jsonl`.
- Without a tracker or without outcome markets the reply is `[]`, as before. A block with a vote is refused without the
  first, and one whose vote decides on an outcome without the second.
- The formats of `ledgers.bin` and of a checkpoint are not changed.

## Which states can occur

| State | By signed blocks | Only in a seeded engine or a checkpoint |
| --- | --- | --- |
| a vote tracker, outcome markets, markets of Main | | all three: outside the tests nothing creates them, so a fresh node refuses these votes |
| a halted market of Main, a template, an open and a decided vote | yes, once those exist | |
| votes that expire in one millisecond | yes, two votes of one block | |
| no round, or a voter that is only a signer | yes, in one corner, below | |
| other nanoseconds inside a millisecond | | yes: a block has whole milliseconds, except in a node started from a #115 state file, which does not serve `/info` |
| a time before 1970 | | yes: a vote expires seven days after its block |
| a round without a record | | not in `hl-node`, whose rounds always have one; the reply of #115 is that without a round |

The corner: a validator without stake whose profile names a protected key of the chain that has no profile itself.
Its key counts as active ([live signers](../RE-010-node115-vote-tracker-live-signers/README.md)), so it may open a
vote, but it gets no weight there. If it is in the member set it is recorded as a signer, else there is no round. The
tracker of #115 made both rows in the two cases `without stake`, with such active signers and weights, and `hl-node` makes them in the signed block of
`a_voter_without_stake_is_not_listed`. That test puts the profile into the staking state; no action registered it.

## Reproduce

Python 3 with capstone and numpy, which the imported packets need, and rustc/cargo 1.95.0. The ELF is read as data
and its instructions are interpreted; nothing of it is executed.

```sh
p=research/work-items/RE-012-i11361-live-vote-and-halt-replies
python3 -B $p/halts.py      # recomputes halts.json, halted-holdings.jsonl and halts.txt, about 25 s
python3 -B $p/votes.py      # recomputes votes.jsonl, templates.jsonl and votes.txt, about 20 s
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- \
    halted_market vote_replies the_replies_list a_voter_without_stake a_checkpoint_shows
bash $p/controls.sh         # one source fault at a time; each must fail a test
```

`halts.txt` and `votes.txt` list the runs, the stand-ins and the one-byte changes of the target, all noticed. [offline.log](offline.log)
has the output of these commands. After each run the reply has freed its copy of the state and the state has the same
bytes. The tests compare the replies of `hl-node` with the vectors, also after encoding and decoding the ledger, and
ask over loopback HTTP before and after each vote of a signed block and after a restart.

## Limits

- Python answers some calls in the place of #115. [stand_ins.py](stand_ins.py) counts them, and `halts.txt` and `votes.txt`
  list all that a run reached.
  - In every run: the allocator (`0x6355830`, `0x635a7a0`, `0x635de30`) and `memcpy`; where they are called, `memset` and
    `memcmp`.
  - In `webData2`, two functions of #115: the collector of the open orders `0x2c6f300`, which returns none here, and the
    lookup of an account `0x4716be0`, which returns the account that was laid out. Both are replaced in
    [holdings.py](../RE-015-i3921-web-data-state-115/holdings.py), whose header names only the first.
  - In the two closures of `votes.py`: the clock, and the `lock xadd` that releases the read lock (`0x2a59b7d`, `0x2a58c40`).
  - In the tracker `0x3691520`: the active signers `0x4224b30` and the weights `0x4224130` of a new vote, as in the packet
    of the tracker. They decide who may vote, not what the reply shows.
- `outcomeMeta` still answers as if no vote had registered an outcome, which is wrong after such a block.
- A Main with custom margin tables still has no reply from `hl-node`, because their descriptions are not kept.
- Next: the outcomes and questions of `outcomeMeta` (`0x2b91db0`).
