# RE-011 #3917: the global vote `fff` sets how much `withdraw3` leaves in the bridge

Question: which governance vote writes the Bridge2 member `r`, and what do the bridge votes do in hl-node?

- Component ID: `bridge` (#3917). The Rust changes are in `src/exchange` and `src/hl-node`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: the commit that adds this packet. The machine comes from the merged RE-011-i3917-bridge-switch-votes.
- Claim status: the table is observed by interpreting the target bytes. The binary is never run. No use of `a` outside the vote was found.
- Scope included: word 119 of a selected global vote, from the entry of each handler to its return.
- Scope excluded: how a vote is selected (RE-010-node115-exchange-global-vote). No gate is requested.

## Reproduce

From the repository root, Python 3.12 and rustc 1.95.0, offline, no side effects:

```sh
python3 -B research/work-items/RE-011-i3917-bridge-reserve-vote/verify.py      # seconds
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test bridge_reserve_vote_emulated
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib global_votes_stop_withdrawals
python3 -B research/work-items/RE-011-i3917-bridge-reserve-vote/mutants.py     # restores the sources
(cd research/work-items/RE-011-i3917-bridge-reserve-vote && sha256sum -c MANIFEST.sha256)
```

## Evidence

Addresses are virtual. `r` is the first member of Bridge2: a tag, then the words `i` and `a`, as the serializer
`0x44d2370` names them. That is `+0xba0..+0xbb8` of the exchange state, and `+0x1710..+0x1728` for the third handler.

| Vote | Effect | `0x28cd7a0` | `0x538cd30` | `0x5397b50` |
| --- | --- | --- | --- | --- |
| word 119 (`fff`), `b` | clears `r` | `0x28d0d58` | `0x53902d4` | `0x539b0f4` |
| word 119 (`fff`), `c` with `i` and `a` | stores both in `r` | same | same | same |

- `i`, then `a`, must be below `0x0ccccccccccccccc`: otherwise `0x154` with the word as its detail. Then `i` above `a`
  gives `0x155`. A refused vote leaves `r` as it was.
- `withdraw3` refuses with `0x28` if the amount plus `i` is more than the bridge balance (RE-011-node115-withdraw3). So the
  vote sets a reserve that withdrawals cannot touch. `verify.py` checks the two reads in each of the three copies:
  `0x2c3ef95`, `0x5597c45` and `0x559e505`, and 13 bytes on.
- A search for the six offsets in all of `.text` found only these three functions testing the tag of `r` at its place in
  the exchange state and reading one of its words. None of them reads `a`. A reader that gets a pointer to Bridge2 would
  not show in that search.

[oracle.tsv](oracle.tsv) has 164 votes: `b`, and all pairs of 9 values for `i` and `a`, each on an empty and on a set `r`.
The three handlers give the same rows. The rest of the `0x6000` bytes of state stays as it was; otherwise the run stops.

Control: each of the 4 conditional jumps of the arm in `0x28cd7a0` was turned around, and each changes rows.

## Implementation and comparison

- `Exchange::apply_global` applies `fff`, which it refused as unsupported.
  `src/exchange/tests/bridge_reserve_vote_emulated.rs` replays all 164 rows with equal status, detail and `r`.
- hl-node took only `G`, `Z` and `aa` of the global votes in blocks. Now it also takes `ccc`, `fff`, `BB(L)` and `BB(o)`, with the same
  code (`BridgeSwitches`) on its own `Bridge2State`. They need more than two thirds of the stake and one address of the list.
- `withdraw3` in hl-node now looks at the stop, at `oaw` and at `i`, which it left at their defaults.
- `ledgers.bin` gets a last section with the stop and `r`, left out if neither is set. `oaw` and `dvpd` were stored before.
- Unit test `global_votes_stop_withdrawals`: votes of each kind in blocks, the withdrawals after them, a restart in two
  places, and votes without the list, without the stake and from an unknown signer.
- [mutants.py](mutants.py): 13 of 13 faults in the Rust code fail a test, 5 in the replay and 8 in the unit test.

## Results and limitations

- The meaning of `a` is unknown. Only the vote itself compares it with `i`; otherwise it is only written out
  ([search](../RE-011-i3917-bridge-absent-members/README.md)).
- hl-node still refuses a block with any other global vote.
- The list of addresses that #115 needs is fixed in the binary, so the test plans the votes of a listed address without
  its signature.
- No progress gate changes.

Whether a function that gets a pointer to Bridge2 reads `a` was looked at since: only the writers of `r` do.
