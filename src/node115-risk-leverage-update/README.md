# node115-risk-leverage-update

Independently written Rust (MIT) for node #115 `0x44831a0..0x44834f3` (851 B): change one position
leverage in a per-user `IndexMap` and move the margin aggregate of the user from the old to the new
margin. Workspace: `l1` (the function and a `qtys` module with saturating, reporting operators),
`sink` (opaque stand-in for the overflow sink `0x4524e40`) and `bin` (harness `recon`). Functions
named `other_*`, `sib_*` and `anchor` exist only for the harness. Names and field meanings are
inferred.

The byte comparison is relocation-qualified (`851/851 B`, `0` non-relocation differences across all
`799` non-relocation bytes, `13` ELF relocations); see
`research/work-items/RE-007-node115-risk-leverage-update/README.md`.

Build & test:
`cargo +1.95.0 build --release --locked --offline` and
`cargo +1.95.0 test --locked --offline` in this directory. It uses the vendored indexmap 2.10.0
under `../node115-risk-spot-hold-release/vendor`.
