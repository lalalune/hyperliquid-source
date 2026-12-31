# RE-012-i11361-refused-writer-replies: eight /info replies over stores that only refused actions write

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `f325643cd5`. No reference source for
  the node.
- Claim status: observation for the writer census and the interpreted replies in
  `observations.txt`; inference where labelled.
- Scope included: `userAbstraction`, `userDexAbstraction`, `validatorL1Votes`, `perpAnnotation`,
  `perpCategories`, `perpConciseAnnotations`, `tokenAnnotation` and `tokenConciseAnnotations` in
  `hl-node`; the error reply for an unknown DEX in `meta`, `clearinghouseState`, `subAccounts` and
  `marginTable`, and for an absent custom margin table.
- Scope excluded: replies over a populated store, state loaded from a #115 state file, and every
  progress gate. No byte window is registered.

## Question

`hl-node` answered these requests with its own status 500, because the state was "not loaded".
Which actions can change that state in #115? `hl-node` refuses a whole block that holds an action
it does not implement. If every writer is such an action, the store in `hl-node` is as it was
created, and the #115 reply over the untouched store is the correct one.

## Writers

`verify.py` decodes every function that refers to a writer and requires the exact list of sites.
"Copies" are the direct, central and timed instances of one source function.

| Store | Writer | Reached from |
| --- | --- | --- |
| Account class, usage row +0x3c | `0x2c767d0`, copies `0x560dd90`, `0x560eb10`. Of the 73 functions that take a mutable usage row, only these store the byte | 10 sites per copy: actions 72, 73, 76, 77 and 78 ([user abstraction](../RE-010-node115-user-abstraction/README.md), [agent abstraction](../RE-010-node115-empty-key-handlers/README.md)) |
| Flags, exchange +0x7b8 and +0x7b9 | one byte store each in `0x28cd7a0` and its copies `0x538cd30`, `0x5397b50` | `VoteGlobalAction` ([vote words 11 and 12](../RE-010-node115-set-bole-votes/README.md)) |
| `validator_l1_vote_tracker`, exchange +0x4bc8 | `0x3691520`, the only caller of the entry search `0x3cc87b0` | `validatorL1Vote`: `0x2bef7b0` and two copies |
| Perp annotations, exchange +0x4638 | `0x2c47660` and two copies, through `0x3be11d0` | `perpDeploy` |
| Token annotations | `0x3c4a260` | `spotDeploy`: `0x2c543a0` and two copies |

`hl-node` refuses each of these nine actions (`every_writer_of_the_unserved_stores_is_refused`).
That has changed for `validatorL1Vote`: blocks run it when the ledger has a vote tracker, and `validatorL1Votes`
then lists its votes ([live votes and halts](../RE-012-i11361-live-vote-and-halt-replies/README.md)). Without a tracker the
vote is still refused and the reply is the one here.

## Replies

The closures run whole on interpreted #115 bytes, then the reply selector `0x2f00c30`:

- `userAbstraction` `0x2a50320` and `userDexAbstraction` `0x2a430d0`: no row or classes 0 to 4,
  with the four flag pairs (48 runs). A user without a row gets the lazy default `0x64fd9b0`. The
  runs execute the real `Once` and constructor `0x3d1e770`; the class it writes is 0. With clear
  flags the bodies are `"default"` and `null`.
- `validatorL1Votes` `0x2666fe0`: an empty ring and a tree without a root both give `[]`.
- The five annotation replies were already interpreted, including the empty store and refused
  coins: [perpAnnotation](../RE-015-i3921-perp-annotation-115/README.md),
  [perpCategories and perpConciseAnnotations](../RE-015-i3921-perp-categories-115/README.md),
  [tokenAnnotation](../RE-015-i3921-token-annotation-115/README.md),
  [tokenConciseAnnotations](../RE-015-i3921-token-concise-annotations-115/README.md).
- Status 500 with the body `null` for an unknown DEX, a coin that does not resolve or a margin
  table that is absent: [DEX refusal](../RE-015-i3921-dex-refusal-115/README.md),
  [margin table refusal](../RE-015-i3921-margin-table-refusal-115/README.md).

## Implementation and checks

`src/hl-node/src/http_server/refused_writers.rs` holds the replies, using the existing `info-api`
writers and rules. `src/hl-node/tests/refused_writer_replies.rs` compares loopback HTTP replies
with `vectors.tsv` here and with the DEX and coin vectors of the packets above.

```sh
p=research/work-items/RE-012-i11361-refused-writer-replies
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml | cat
bash $p/controls.sh
```

`verify.py` rejects four one-byte changes to the closures; `controls.sh` rejects four source
faults. `offline.log` holds the results. Pipe the test output: one existing test,
`full_disk_rlimit_fsize_...`, runs a child under `ulimit -f` that inherits stdout, and it fails
when stdout is a log file already over that limit.

## Limitations

- The class census covers functions that call the row entry (`0x26f6bd0`, `0x582c250`) and store
  to `[reg + 0x3c]`. A store through a pointer passed to another function would not be found.
- Inference: both flags start clear. No instruction that creates the exchange was traced for them.
- `hl-node` does not load a #115 state file into its engine. When it does, or when it runs one of
  the nine actions, these replies must read the loaded stores.
- An annotation or vote present in the real chain state is absent here, so a reply equals #115's
  only for the state that `hl-node` can represent.
- `openOrders`, `perpDexLimits` and `perpDexStatus` keep the local error for an unknown DEX; their
  error path was not checked.
- A stored custom margin table still gives the local error, because its description is not kept.
