# RE-009 / #11359: remove sample leaves and fail closed on incomplete #115 roots

- Component ID: `abci` / `storage`
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source base: `06723757c2eb7991553fcf5713a745665f711191`
- Claim status: established local implementation change plus existing target-bound slot/tree observations; no target execution or complete native state root
- Scope: the unchecked #11359 sample-leaf/root-completeness item only. No certificate, block-wire, checkpoint-file decoder, networking or progress-gate change.

## Bounded question

Can `hl-node` stop hashing three fixed sample values into its local integrity root, and can the separate 59-slot #115 API refuse to return a plausible partial root while identifying every unavailable native input?

The base local root hashed fixed orderbook calculations, staking/consensus constants and bridge constants at local indices 2–4. Those values were not the corresponding #115 fields. The existing [checkpoint-to-root join](../RE-009-node115-checkpoint-to-root-slots/README.md) authenticates 59 native positions from compact writer `0x5480950`, expanded writer `0x5481900`, root capture `0x4e34ce0` and job setup `0x54423c0` (all ELF virtual addresses). Slot 0 is the 16-input Locus group; slots 1–58 are Exchange fields. The wire-only Locus `aux` trailer has no root slot. The [completeness reference](../RE-001-i11359-w48-root-completeness/README.md) establishes that unavailable reconstruction is distinct from native `Empty` and `Omitted` outcomes.

## Implementation

`src/hl-node/src/engine.rs` now hashes only actual local inputs: block history, deterministic EVM KVS/LtHash state and, when present, encoded ledgers. The fixed orderbook, staking and bridge sample leaves and their three persisted digest fields are removed. Local indices 0–2 have no native slot meaning. In particular, the local EVM digest is not native slot 31 (`hyper_evm`). The local checkpoint magic changes from `HLN115CP` to `HLN115C2`; old sample-leaf checkpoints are not silently decoded as the new local format. This is an authored local format revision, not a #115 wire or state-format claim.

`Node115RootReport::compute_state_root` in `src/hl-node/src/checkpoint_root.rs` now implements the complete-root boundary. It first collects all missing index/name pairs and returns `Node115RootError::MissingSlots` without reduction or a digest. Once all 59 inputs are established, it reuses `reduce_top_level_capture` and `compute_reduction_tree_root`; native `Empty` and `Omitted` inputs remain valid and surviving values retain their original sparse indices. The error and fail-closed policy are authored API behavior, not recovered native error variants.

`src/hl-node/README.md` keeps the local integrity root explicitly incomparable with a #115 state root and documents the separate complete-root API.

## Offline fixtures and controls

All inputs are source, the authenticated retained ELF, or small synthetic in-memory fixtures. No captured executable, public network, signing, keys, chain data or paid sync was used.

The Rust controls cover:

- each of the 59 positions missing individually: all 59 return the correct index/name and no root;
- a local engine before and after a block and checkpoint restore: all 59 native inputs remain unavailable even though the local integrity root succeeds;
- all 59 explicit `Empty`/`Omitted` inputs: reduction is allowed and matches the empty top-level row vector;
- present values only at slots 0 and 58: the composed root retains indices 0 and 58 rather than compacting them;
- existing compact-exchange fixtures: malformed extent, wrong height, invalid flags, missing allocations and known empty/populated subtrees retain their prior behavior;
- restart, missing/altered ledgers, checkpoint interruption and loopback synchronization: the revised local format remains deterministic and corruption checks still fail closed.

For an empty Testnet state without ledgers, the base local root was `0xf336ef6d55f286370a8705a6ff1a455a5ce5062582916f0b76e836e9382971ee`; the actual-input-only `HLN115C2` root is `0x482138134948aa736cc591c5945d2d8f57ec36307345b14fd31ba8b5cafaf08d`. This before/after pair demonstrates removal of the old local samples, not equality to any native root.

## Reproduce

From the repository root on Linux x86-64 with Rust/Cargo 1.95.0 and Python 3.12.3:

```sh
make doctor verify
python3 -B research/work-items/RE-009-node115-checkpoint-to-root-slots/verify.py
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/work/i11359-root-samples/target"
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
make catalogue
make verify test catalogue-check
```

The complete `hl-node` run passed 386 tests in 59 suites with zero failures. It includes the three new root-completion unit tests, the extended local/native separation integration test, checkpoint restart and loopback process tests. Existing dependency warnings remain; there was no test failure in the final run. See [offline.log](offline.log) for selected actual output and exact commands. Full raw logs remain transient under ignored `work/i11359-root-samples/` in the Linux sandbox.

No byte-window comparison, normalization, helper/relocation closure claim or source-to-target machine-code identity measurement was added. The binary anchors are rechecked by the existing static slot verifier; the new code is independently authored Rust and no new progress gate is requested.

## Results and limitations

The fixed sample leaves are gone, and incomplete #115 captures can no longer yield a partial digest through the report API. Existing local loopback users still compare only the explicitly local integrity root.

A complete native root is still unavailable: the compact implementation has missing slots, no authenticated real checkpoint and same-height recorded root is supplied, block/certificate execution parity is not established, and no end-to-end #115 synchronization claim is made. Old local checkpoints require explicit regeneration; no migration is attempted. Whole-node reconstruction and all component gates remain incomplete.

Next: implement one remaining native child layout from the existing slot inventory and validate it against a sanitized same-height subtree fixture without converting other unavailable slots into empty inputs.
