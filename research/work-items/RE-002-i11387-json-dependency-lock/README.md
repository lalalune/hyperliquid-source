# RE-002-i11387: pin the target-grounded JSON dependency set

- Component: build provenance / public dependencies, issue **#11387** quick checklist item.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base source revision: `8ef6b64b6ac257b27f91697208fafb7a5a3ffd01`.
- Claim status: observation about the integrated offline lock and linked rebuilt executable; no gate change.
- Scope: `serde_json`, `memchr`, `itoa`, the five affected manifests/locks, and release-build non-regression.
  The complete 131-crate graph, private forks, system-library closure and whole-ELF identity remain open.

## Live locks after the integrated node update

The table and linked-body measurements below describe the original review.
[53fe4056ce](https://github.com/lalalune/hyperliquid-source/commit/53fe4056ce5bd5fcf09a548577fa1600bcb3827f)
subsequently changed only the integrated `hl-node` memchr pin to 2.7.4
at `src/hl-node/vendor/memchr-2.7.4`. The other four locks retain 2.8.2.
The verifier checks each lock, its Cargo patch path, the vendored package
and its license files separately from the historical record. The recorded
linked-body results do not measure the later 2.7.4 build.

## Target evidence and source provenance

The existing [JSON reader packet](../RE-002-node115-json-read-positions-link/README.md) builds unmodified
`serde_json 1.0.152` with `memchr 2.8.2`. Its ten complete FDEs cover 849 relocation-qualified bytes at
ELF VAs `0x5c4f7a0`, `0x5c50df0`, `0x5c52670`, `0x5c56600..0x5c56760`, `0x5c56920` and
`0x5c56b30`; the `memchr 2.8.4` control differs. That packet explicitly does not prove a unique upstream
version for every target function.

The existing [tuple line-writer packet](../RE-012-node115-tuple-line-writers/README.md) distinguishes
`itoa 1.0.11` from 1.0.19 in six relocation-qualified writers totaling 4,114 bytes at ELF VAs
`0x50e39e0`, `0x50e50b0`, `0x50e4c70`, `0x50e32a0`, `0x50dfa20` and `0x50e5300`.

This change reuses those licensed sources already in the repository; it downloads and imports nothing.
[records.json](records.json) binds each directory to its base-revision Git tree. The `.cargo_vcs_info.json`
revisions are `c9f1e3b0216328591262889d9a1c2771f3dd5fff` for `serde_json` and
`a61ac1a3638e8b6bdc42226ad38431e626a02c72` for `memchr`. The unchanged `itoa` source archive SHA-256 is
`49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b`, as recorded by its original packet.

| Package | Previous integrated lock | New integrated lock | Existing licensed source |
| --- | --- | --- | --- |
| `serde_json` | 1.0.154 | **1.0.152** | `src/global-constants/vendor/serde_json-1.0.152` |
| `memchr` | 2.8.3 | **2.8.2** | `src/global-constants/vendor/memchr-2.8.2` |
| `itoa` | 1.0.19 | **1.0.11** | `src/node115-risk-question-entry/vendor/itoa-1.0.11` |

`hl-node` and `node-runtime` use these paths directly and in `[patch.crates-io]`. `action-dispatch` and
`net-utils` had exact `serde_json = "=1.0.154"` requirements, so they move to 1.0.152 as well. The
standalone locks of those crates and `global-constants` were regenerated offline to prevent manifest/lock
drift. Every affected lock retains exactly one path-backed package of each name and no external source.

## Integrated release comparison

Rust 1.95.0 built the base and changed `hl-node` release executables offline with an empty Cargo home.
The final base already contains the direct-path `bytes 1.11.1` dependency required by the integrated
resolver, so neither side carried a local build unblock and the pair differs only by the JSON pins.
[before-linked.json](before-linked.json) and [after-linked.json](after-linked.json) are the complete raw
measurements. `linked_bodies.py` compared equal-length FDE bodies against the authenticated #115 ELF. The
masked row ignores only RIP-relative `disp32` and direct call/jump `rel32` fields that leave a function.
The reference-qualified row additionally requires surviving function pairs, matching import names, compatible
sections and the script's limited constant checks. Neither executable was run for this comparison.

| Rebuilt release code | Before | After | Delta |
| --- | ---: | ---: | ---: |
| Rust library functions | 5,382 | 5,382 | +0 |
| Masked library bodies | 1,676 (580,740 B) | **1,691 (587,881 B)** | **+15 (+7,141 B)** |
| Reference-qualified library bodies | 337 (88,470 B) | **338 (88,690 B)** | +1 (+220 B) |
| Native functions | 61 | 61 | +0 |
| Masked native bodies | 60 (62,414 B) | **60 (62,414 B)** | +0 (+0 B) |
| Reference-qualified native bodies | 52 (60,218 B) | **52 (60,218 B)** | +0 (+0 B) |

The issue's non-regression condition holds for both library measures and for the separate native control.
The after build also matched itself on all 7,515 FDEs with zero lost and zero undecoded bodies. Executable
hashes remain checkout-path-dependent; they are recorded in the raw JSON, not treated as reproducible IDs.

## Tests and corruption controls

An empty-Cargo-home, `--offline --locked` test matrix passed **1,102 tests with zero failures**:

| Manifest | Passed | Test binaries reporting results |
| --- | ---: | ---: |
| `src/hl-node/Cargo.toml` | 397 | 59 |
| `src/node-runtime/Cargo.toml` | 273 | 65 |
| `src/action-dispatch/Cargo.toml` | 306 | 40 |
| `src/net-utils/Cargo.toml` | 101 | 24 |
| `src/global-constants/Cargo.toml` | 19 | 8 |
| `src/node115-alt-trading-action-deserialize/Cargo.toml` | 6 | 2 |

The sixth manifest checks the integrated resolver's `node115-alt-trading-action-deserialize` dependency;
its standalone patch set remains outside the five JSON-pinned manifests. [verify.py](verify.py) rechecks the
target digest, source package versions and licenses, all five locks, the integrated lock digest and
linked-library non-regression. Its five negative controls reject a wrong target, wrong `serde_json` version,
wrong `memchr` source, reduced masked library total and reduced reference-qualified native total. The
pre-existing RR-03 audit's six controls also pass. Only the audit's integrated lock digest, package count,
byte-version row and three affected crate rows were updated; unrelated stale coverage was not folded into
this bounded change.

Later lock-only changes re-pin `hl_node_lock_sha256` and keep the previous digest in `records.json`:
be845eac9a (secp256k1 for `hl-node`) and f92f2a0f97 (path package `node115-locus-scalar-root`) left the three
JSON pins, their sources and the offline closure (415 nodes, 0 external sources) unchanged. bcc77a5c55
(the dependency edge `hl-node` -> `node115-daycount-date`, a path package already in the lock graph) did the
same; its predecessor digest is kept as `pre_daycount_hl_node_lock_sha256`.

## Reproduce

From the repository root on Linux with Rust 1.95.0, Python 3.12 and Capstone 5.0.7:

```sh
export CARGO_HOME="$PWD/work/i11387/empty-cargo"
export CARGO_TARGET_DIR="$PWD/work/i11387/test-target"
for manifest in src/hl-node/Cargo.toml src/node-runtime/Cargo.toml \
  src/action-dispatch/Cargo.toml src/net-utils/Cargo.toml src/global-constants/Cargo.toml \
  src/node115-alt-trading-action-deserialize/Cargo.toml; do
  cargo +1.95.0 test --manifest-path "$manifest" --offline --locked
done
CARGO_TARGET_DIR="$PWD/work/i11387/after-target" \
  cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
python3 research/work-items/RE-002-i11387-json-dependency-lock/verify.py
python3 -m unittest tests.test_i11387_json_dependency_lock
```

The comparison was produced by importing `linked_bodies.py`, calling `measure()` on the base/after release
ELFs and saving the returned documents without rewriting the packet's historical integrated-node record.
The raw documents retain the full group totals and first-party hit details. `make catalogue` regenerated
the final comparison's derived coverage tables; `research/progress.json` and all acceptance gates are
unchanged by this work.

## Limitations and next step

This is not a complete source lock or proof that every `serde_json`/`memchr` body uniquely identifies one
upstream release. Feature unification, private patches, the remaining 128 target-named crates and four
missing shared libraries still need closure. Masked and reference-qualified functions are not raw whole-ELF
identity; data, vtables, unwinding and complete relocation/constant semantics remain outside this metric.
The captured node was never executed, and no network, signing or key operation occurred.

Next: apply the same evidence schema to the remaining unchecked 131-crate machine-readable version table.
