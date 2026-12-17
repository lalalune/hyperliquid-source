# RE-001: registered windows whose panic Locations name another component

- Components: all 23 (cross-component attribution). Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the Location files each function references; inference for what the
  disagreements mean. Partial audit. No window, gate or registry row is changed.

## Question

Rule (h) asks that a window be attributed to the component that owns its code. The
[FDE ownership packet](../RE-001-node115-fde-component-ownership/README.md) lists 2,461 #115 functions
that reference a first-party `core::panic::Location` and the components their files map to. Where does
that disagree with the component or dependency tag in the live registry?

## Method

[conflicts.py](conflicts.py) joins `location-functions.tsv` with every node115 window whose start and end
equal a tsv range. [locfiles.py](locfiles.py) independently decodes the Location file names of each
disagreeing function (Capstone 5.0.7, RIP-relative operands that hit an `R_X86_64_RELATIVE` slot naming a
`.rs` path). [bincode.py](bincode.py) lists every bincode source path embedded in the binary and how
registered windows mentioning bincode are tagged. All numbers below are in [offline.log](offline.log).

## Results

1,286 of the 2,461 tsv functions are registered as whole-function windows.

| Class | Windows | Bytes |
| --- | ---: | ---: |
| first-party, registered component among its Location components | 1,151 | 900,534 |
| first-party, Locations name only other components (`other_only`) | 103 | 104,463 |
| tagged `dependency`, references first-party Locations | 32 | 19,685 |

The independent decode finds a first-party Location file in all 135 disagreeing rows, so the tsv join holds.

**`other_only` is mostly inlining, not misattribution.** The Location files are small helper modules
inlined into callers: `z_forks/bincode-fork/src/enc/write.rs` (20 rows), `l1/src/qtys/*` (36 file hits),
`base/src/u.rs` (15), `base/src/lock_id.rs` (9). Examples: nine evm-rpc `evm_rpc.rs` lock-scoped handlers
(21,432 B) carry only `base/src/lock_id.rs`; nineteen consensus encoders (7,839 B) carry only
bincode-fork Locations. A Location alone does not decide the owner; it is a lead for each lane to check.
The list is in [conflicts.json](conflicts.json) (`rows`, with `location_files`).

**Dependency-tagged rows with first-party code (32 / 19,685 B).** std/alloc/core generics
(`LocalKey::with`, `Vec::from_iter`, `Map::try_fold`) whose bodies contain inlined first-party closures
(`base/src/lock_id.rs`, `l1/src/asset/pdi.rs`, `l1/src/books.rs`), plus bincode-fork encoders tagged
`vendored-crates`. Rule (i) keeps upstream generics as dependency code, but these bodies can only be
reproduced with the first-party closure, so the component scope has to include them.

**Bincode is the private fork.** The binary embeds four bincode source paths, all under
`z_forks/bincode-fork/src/`; no published `bincode-*` path appears (a missing path does not rule out
panic-free published bincode code). Registered windows that mention bincode are tagged inconsistently:
183 carry no dependency tag (serialization 115, consensus 55, node-runtime 7, transport 4, staking 2) and
28 do (27 `vendored-crates`, 1 `rust-core` drop glue). Two foundation windows, `0x2935e30` (680 B) and
`0x29360e0` (155 B), are labelled `bincode (2.0.1)` and tagged `vendored-crates`; `0x29360e0` references
`z_forks/bincode-fork/src/enc/write.rs`. Their bytes match a build with published bincode 2.0.1, which
shows the fork left those functions unchanged; it does not make them published-crate code.

## Unknowns and next steps

- Whether the 103 `other_only` rows are owned by their caller module (likely, for inlined helpers) needs
  per-lane review; this packet does not retag them.
- The private-fork requirement needs one rule for bincode-fork code: first-party (as
  `research/components.json` maps it, to serialization) or a dependency with recorded private changes.
  The serialization lane should settle that and retag the 28 tagged rows (or the 183) to match.

## Reproduce

```sh
bash research/work-items/RE-001-node115-location-attribution-conflicts/run.sh
python3 research/work-items/RE-001-node115-location-attribution-conflicts/conflicts.py --verify
python3 -m pytest -q tests/test_location_attribution_conflicts_115.py
```
