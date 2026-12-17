# RE-002: first-party locks that needed crates.io again, and the hash version of `node115-base`

- Components: foundation, evm-rpc. Issue: #3929, release requirement RR-03.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation. No gate changes.

## Problem

Earlier on December 17 no first-party lock named a registry package. Merge `5cffa56c2` brought five that do. With an
empty cargo cache they do not build (`no matching package named parking_lot found`). `src/hl-node` was not affected,
because it does not use the new optional feature of `node115-base`.

Commit `ba1c55a06` repaired four of them with packages that were already in the repository. For that it relaxed some
exact versions. One of those changes contradicts #115:

| 64-bit multiplier of `rustc-hash` | Times in #115 |
| --- | ---: |
| `0x517cc1b727220a95` (1.x) | 0 |
| `0xf1357aea2e62a9c5` (2.x) | 114, in 84 functions |

The commit moved `node115-base` from 2.1.1 to 1.1.0, which computes other hashes. The worker table in
`src/node115-base/src/worker.rs` uses them.

## Change

- `node115-base` has `rustc-hash` 2.1.1 again, and `tracing` 0.1.41, the version most recorded #115 matches cite.
  The constant shows the major version of `rustc-hash`, not the patch release.
- The other substitutions stay. `rmp-serde` 1.3.0 and `parking_lot` 0.12.3 are also what most recorded matches use.
- `src/node115-evm-rpc-expensive-call-limiter` still had 20 registry packages and now has none. It uses
  `parking_lot` 0.12.3 instead of 0.12.5. [Its comparison with #115](../RE-011-node115-evm-rpc-expensive-call-limiter-identity/spec.json)
  builds from a separate harness lock, which did not change.
- `src/node115-risk-mark-collect` arrived while this was being finished, with 12 registry packages. It now uses the same
  versions from `src/node115-risk-spot-keyed-refresh/vendor`. It has no tests, and its #115 comparison stays unmatched.

| Crate | Packages from crates.io | Tests with an empty cache, all features |
| --- | ---: | ---: |
| `src/node115-base` | 0 | 240 pass |
| `src/node115-evm-rpc-expensive-call-limiter` | 20 → 0 | 3 pass |

Three published packages are added. [packages.tsv](packages.tsv) has their archive digests, which are the ones the
earlier locks named. The files are those of the archives, except that `tokio` 1.44.2 loses `backtrace`. Cargo compiles
it only under `cfg(tokio_taskdump)`, but locks it and its dependencies in any case.

The merge also added six crates under `src/` that no component owned. They are now in `research/components.json`:
`node115-bincode-container-codec` (serialization), `node115-evm-rpc-expensive-call-limiter` (evm-rpc) and
`node115-risk-{ntl-value-readers,oracle-scaled-value,position-readers,user-state-ntl}` (risk). The four risk crates
had no license field and now say MIT, like the rest. Their `verify.py` checks against #115 still pass.

## Why it was not noticed

The scorecard test compares crates with its last snapshot. It caught `node115-base`, but a new crate with registry
packages is listed and not rejected. The test of this packet fails for any first-party lock under `src/` that needs a
registry, and if `node115-base` locks a `rustc-hash` generation that is not the one in #115.

## Reproduce

```sh
r=research/work-items/RE-002-node115-restored-offline-locks
python3 $r/vendor.py
python3 $r/vendor.py --archives DIR   # DIR holds the three .crate files from static.crates.io
python3 -m unittest tests.test_restored_offline_locks_115
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --all-features --manifest-path src/node115-base/Cargo.toml
```

The test also changes a vendored file, adds a registry package to a lock, and trims a manifest without the
`backtrace` table. Each is rejected. Nothing here runs the captured node.
