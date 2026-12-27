# RE-012 #11361: /info shows halted markets of the main DEX

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (interpreted replies); inference where labelled.
- Scope included: `isDelisted` for markets of the main DEX in `meta`, `allPerpMetas` and the `meta` member of
  `webData2`.
- Scope excluded: every other member of `webData2`, the state format, and every progress gate. No byte window is
  registered.

Question: a decided `validatorL1Vote` halts a market of the main DEX in the blocks of `hl-node`
([apply step](../RE-010-node115-l1-vote-apply/README.md)). What do the replies of #115 show then?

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

## Implementation

- `src/hl-node/src/http_server.rs`: `main_perp_meta_snapshot` takes `isDelisted` from `PerpLedger::halted`. The three
  replies use it.

## Reproduce

Python 3 with capstone and numpy, which the imported packets need, and rustc/cargo 1.95.0. The ELF is read as data
and its instructions are interpreted; nothing of it is executed.

```sh
p=research/work-items/RE-012-i11361-live-vote-and-halt-replies
python3 -B $p/halts.py      # recomputes halts.json, halted-holdings.jsonl and halts.txt, about 25 s
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- halted_market
bash $p/controls.sh         # one source fault at a time; each must fail a test
```

`halts.txt` lists the runs and the one-byte changes of the target, all noticed. [offline.log](offline.log) has the output of
these commands. The tests compare the replies of `hl-node` with the vectors, and ask over loopback HTTP before and
after each vote of a signed block and after a restart.

## Limits

- No block of a fresh node halts a market of Main: only tests and checkpoints fill `PerpLedger::markets` and the vote
  tracker. A node that starts from a #115 state file does not serve `/info`.
- A Main with custom margin tables still has no reply from `hl-node`, because their descriptions are not kept.
