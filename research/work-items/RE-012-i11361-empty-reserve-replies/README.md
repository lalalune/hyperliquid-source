# RE-012-i11361-empty-reserve-replies: the three borrow-lend /info replies when no reserve exists

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `a863ef7f09`. No reference source for
  the node.
- Claim status: observation for the census, the anchors and the interpreted replies in
  `observations.txt`; inference where labelled.
- Scope included: `borrowLendUserState`, `borrowLendReserveState` and
  `allBorrowLendReserveStates` in `hl-node`.
- Scope excluded: replies over stored reserves or positions, state loaded from a #115 state file,
  and every progress gate. No byte window is registered.

## Question

What does #115 answer to the three borrow-lend requests when the state has no reserve, and can
`hl-node` have one? It answered all three with its own status 500, "requires state that is not
loaded".

## Writer

The reserve map is at exchange +0x6c8. Its entry search `0x3cc6ac0` has two callers:

- The [reserve upsert](../RE-010-node115-bole-reserve-upsert/README.md) `0x36a1330` creates a
  reserve. It holds the only call of the vacant-entry insert `0x3f1a150`, and it is reached only
  from the three `VoteGlobalAction` bodies (`0x28d7d04`, `0x5396dac`, `0x53a1bcc`).
- The driver `0x3ce15b0` (10 call sites) stores a complete 0xb0-byte record that its caller
  supplies. The [argument](../RE-006-node115-element-argument/README.md) and
  [producer](../RE-006-node115-argument-producers/README.md) packets trace those records to earlier
  lookups and to the vote bodies. Inference: it writes back existing reserves.

`hl-node` refuses a block with a global vote, so it has no reserve. It also refuses `borrowLend`
(`every_writer_of_the_unserved_stores_is_refused`).

## Replies

`verify.py` runs each closure whole, with the map as a tree without a root and as an empty ring:

| Request | Closure | Result |
| --- | --- | --- |
| `borrowLendReserveState` | `0x2a40cc0` | an error for every token: `0xfa` at or above the token count, otherwise `0xf1` subtype 0. The service sends every tag other than `0x1a2` to its error join (`0x297452f`, `0x29754f8`): status 500, body `null` |
| `allBorrowLendReserveStates` | `0x2a3c600` | 200 `[]` |
| `borrowLendUserState` | `0x2a47db0` | 200 `{"tokenToState":[],"health":"healthy","healthFactor":null}` |

- A user without a row gets the lazy default at `0x64fb8b0`. The run executes the real `Once` and
  the constructor `0x3714110`.
- The error reply is run with the code of
  [the DEX refusal packet](../RE-015-i3921-dex-refusal-115/README.md).
- Three byte changes to the closures are rejected.

Lead for the `info-api` owner (#3921): `InfoHttpHandler` answers `borrowLendReserveState` for a
token without a reserve with status 200 and `null`. #115 answers 500 and `null`. That crate is not
changed here.

## Implementation and checks

`src/hl-node/src/http_server/refused_writers.rs` gives the three replies with the `info-api`
writers. `src/hl-node/tests/refused_writer_replies.rs` compares loopback HTTP replies with all 14
rows of `vectors.tsv`.

```sh
p=research/work-items/RE-012-i11361-empty-reserve-replies
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test refused_writer_replies
bash $p/controls.sh
```

## Limitations

- The driver `0x3ce15b0` could insert a record for a token without a reserve if a caller supplied
  one. That no caller does is an inference from the RE-006 packets, not a result of this census.
- Inference: without a reserve no user holds a position. The writers of the user map were not
  traced.
- `hl-node` does not load a #115 state file into its engine. When it does, or when it runs global
  votes, these replies must read the stored reserves.
