# RE-012: build node #115 `net-utils` without a crates.io cache

- Component: `transport`. Issue: #3929, release requirement 3 (pinned public dependencies).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation about this repository's build inputs. No claim is made about the
  dependency versions inside the captured binary, and no gate changes.

## Question

Can `src/net-utils`, including its optional features, be built from files in this repository alone?

## Before and after

| | Before | After |
| --- | --- | --- |
| Packages in `src/net-utils/Cargo.lock` | 125, of which 46 come from crates.io | 117, of which 0 come from crates.io |
| `cargo metadata --offline --locked`, uncached registry | fails: `no matching package named futures-util` | succeeds |
| Offline tests with an empty `CARGO_HOME` | cannot run | pass for all 11 feature and profile sets in [offline.log](offline.log) |

## What changed

- 27 published packages are added under `src/net-utils/vendor/`. [packages.tsv](packages.tsv) lists
  each version, license, published archive digest, file count and tree digest. The archive digests
  equal the checksums recorded in the previous lockfile.
- Packages already vendored for the node build are reused. This moves `memchr` from 2.8.4 to 2.8.3
  and `serde`, `serde_core` and `serde_derive` from 1.0.228 to 1.0.229.
- The optional `serde` requirement is widened from `=1.0.228` to `>=1.0.228, <=1.0.229`. Existing
  evidence probes that use this crate and lock 1.0.228 keep resolving.
- Seven packages leave the lock: `bitflags`, `redox_syscall`, `syn` 2, `wasi`, `windows-link`,
  `windows-sys` and `zerocopy-derive`. `syn` 2 was used by `serde_derive` 1.0.228 and
  `zerocopy-derive`. The others serve platforms or configurations other than the target.

Every vendored file is identical to the published package except six manifests:
`getrandom`, `mio`, `parking_lot_core`, `socket2`, `tokio` and `zerocopy`. `vendor.py` removes
their dependency tables for Windows, WASI, Redox and `cfg(any())`, and the feature strings naming
those packages. It fails if any other top-level manifest section would change. Each package keeps the
published `Cargo.toml.orig`. Consequently this crate no longer resolves on Windows, which is not a target.

## Reproduce

```sh
p=research/work-items/RE-012-node115-net-utils-offline-lock
python3 $p/vendor.py --self-test
python3 -m unittest tests.test_net_utils_offline_lock_115
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked \
  --manifest-path src/net-utils/Cargo.toml --all-features
```

With the 27 `.crate` files downloaded from crates.io, `vendor.py --archives DIR` also compares every
file with its archive. That comparison was run for this packet and its output is in the log.

Negative controls: a changed byte, a missing license and an extra file each fail the tree check, and
asking to trim the live `libc` dependency of `mio` fails.

## Limits

The vendored versions are the ones this reconstruction already locked. The target embeds paths under
`z_vendor/`, which do not carry versions for most packages, so private changes there remain unknown.
