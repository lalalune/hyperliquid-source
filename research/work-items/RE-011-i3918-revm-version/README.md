# RE-011 #3918 · Which revm release does node #115 vendor?

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The node was not run.

## Question

The issue lists two answers: revm 41.0.0 (the RE-002 byte census) and revm 40.0.3 (an era inference in the private-fork
audit). Which one do the node's own bytes support?

## Observations

- crates.io (`revm-deps.json`): revm 40.0.3 depends on revm-bytecode 11.0.1, revm-context 18.0.3, revm-context-interface
  19.0.3, revm-handler 20.0.3, revm-inspector 21.0.3, revm-interpreter 37.0.3 and revm-state 12.0.1. revm 41.0.0 depends on
  release 41.0.0 of every subcrate. `sets.json` holds both sets; the test checks them against `revm-deps.json`.
- Node #115 has 125 panic Locations under `z_vendor/revm-*`, in seven directories (read by
  `RE-002-node115-data-objects/versions.py` `positions()`).
- With that census's rule (a token starts at the recorded line and column), the 41.0.0 set fits all 125 positions. The 40.0.3
  set fits 109: revm-bytecode 2 of 6, revm-context-interface 48 of 58, revm-interpreter 27 of 29; the other four directories fit
  fully. Examples: `revm-context-interface` `src/journaled_state/entry.rs:319:41` is
  `state.get_mut(&address).unwrap().mark_cold();` in 41.0.0 and a lone `}` in 19.0.3; `revm-interpreter`
  `src/instructions/host.rs:67:45` is `*top = U256::from(account.code.as_ref().unwrap().len());` in 41.0.0 and an empty line
  in 37.0.3; `revm-bytecode` `src/legacy/analysis.rs:48:9` is code in 41.0.0 and a comment in 11.0.1.
- `excerpts.tsv` keeps the source line at every position for every release tried, so the score replays without the crates.
  `crates.sha256` lists the digests of the 18 `.crate` files read (static.crates.io).
- revm-precompile and revm-database-interface have no Locations under `z_vendor` (revm-precompile is a fork under `z_forks`).

## Inference

The vendored revm subcrates are the revm 41.0.0 release set. The revm 40.0.3 reading is not supported by the bytes. This
does not date the `revm-precompile` fork, whose Locations fit 36.0.x (fork audit); a fork can be based on an older release.

## Limits

- The rule checks that a token starts at each column, not which token. One release fitting all 125 positions while the other
  misses 16 is the evidence; single positions are weak.
- Only the two published sets were tried; a 41.0.x patch release was not.

## Replay

    python3 research/work-items/RE-011-i3918-revm-version/score.py
    python3 -m unittest tests.test_revm_version_115 -v

`score.py --extract DIR` rebuilds `excerpts.tsv` from unpacked crates (`DIR/<crate>-<release>/`); see `offline.log`.
