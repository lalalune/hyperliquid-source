# RE-007 · #3920 · A new asset of a HIP-3 DEX is halted

Can node #115 disable a DEX right after its assets were registered, and what does
`haltTrading` do to an asset that never traded?

- Component ID: `dex-registry` (issue #3920), used by `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `5d3298f54c`. No reference source.
- Claim status:
  - Observation: the sequences that [`verify.py`](verify.py) derives from the
    target bytes in `tools/x86_115.py`. The captured node is never executed.
  - Inference: the role names.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

## Answer

Yes. The asset step puts each new asset into the set at row +0x4c8 (call
`0x3709480` at `0x446c0b7`). `haltTrading` and `disableDex` read this same set, so
an asset is halted until its deployer sends `haltTrading` with false.

- `haltTrading` with true for an asset in the set succeeds and changes nothing.
  The time of the last settlement (+0x450) stays.
- `disableDex` succeeds when all assets are in the set, also for a DEX that never
  traded. Else it gives 0xf0 `all assets must be halted before disabling dex`.
- The wait of 300 s (0x7d) after a settlement applies to every `haltTrading`
  with true, also for an asset that is halted already.

## The error in `hl-node`

`src/hl-node/src/perp_deploy.rs` kept a second set of halted assets that started
empty. It refused `disableDex` for a new DEX with 0xf0, and the first
`haltTrading` of a new asset set the time of the last settlement, so that the
next one was refused with 0x7d. The set at +0x4c8 was there too, with no reader.
Now it is the only one.

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 10 sequences with 47 steps through the dispatcher
  `0x2c47660` and the asset step `0x38b3f90`, with the set, the time and the
  disabled byte after each step.
- [`offline.log`](offline.log): the output of `verify.py` and of the node tests.
- Code controls: 3 patches, each changes sequences.
- The two other copies of the dispatcher, `0x55aca20` and `0x55b2720`, give the
  same sequences for `haltTrading` and `disableDex`.
- The node test `a_new_asset_is_halted_until_the_deployer_resumes_it` sends the 47
  steps through signed blocks, compares the state after each one, and loads the
  checkpoint from disk after each one. The older tests of the node expected the
  0xf0 for a new DEX and are corrected.

Modelled: as in RE-007-i3920-set-oracle, whose harness this packet uses.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-new-asset-halted
python3 -B $p/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib deployment_tests
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- The stake check of `haltTrading` with false is a stub that is satisfied.
- The DEX has no users and no orders, so a halt settles nothing.
- No window is registered, and no progress gate is requested.
