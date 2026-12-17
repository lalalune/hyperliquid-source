# RE-001 · Node #115 module review, December 13, 2026

We checked whether each registered Rust path builds and how much of the
project has evidence for a full milestone. The review covers all 23 components
at [9b3363f8](https://github.com/lalalune/hyperliquid-source/commit/9b3363f8f6ed3930cad6e40d37522b03d433671a).
The sole target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The Rust and gate tests used `68e208f27c227d73d958e4a24b781e8cb1127cf4`.
The concurrent [#8832](https://github.com/lalalune/hyperliquid-source/pull/8832)
changed comparison evidence and added a separately run test. The Rust tree,
gate definitions and all 32 cited test files are identical at both revisions.
No captured node or visor ran. Network tests used local loopback.

## Component results

The [build log](modules.tsv) records each non-vendored manifest and each
standalone library. A path can include more than one build. Of 309 top-level
paths, 273 have their own manifest, 35 have standalone `lib.rs` files and
`node115-execution-projection` has two nested manifests. The 37 nested manifests
include those two. All 345 checks completed after the two retries below.
The default run skipped one synthetic LZ4 round trip. Running that test
explicitly brought the total to 2,654 passing tests, with none left ignored.

The Rust column sums passing test invocations, including tests of adapters
that can share source code. A zero-test build contributes no behavioral
evidence. The [gate log](gate-tests.tsv) records the 73 Python tests listed
by the 23 components. The final column identifies one remaining question
per component from the [scope map](../../../docs/COMPONENTS.md) and
[prior review](../RE-001-node115-progress-review-2026-12-11/review.json).
It does not imply all other questions are settled.

| Component | Paths | Build checks | Rust tests | Builds with zero tests | Open question |
| --- | ---: | ---: | ---: | ---: | --- |
| Foundation utilities | 50 | 51 | 288 | 17 | Which scheduler and work calls remain unresolved in blocking dispatch? |
| Serialization fork | 28 | 34 | 140 | 12 | Which private codec variants and error layouts remain unassigned? |
| Storage and snapshots | 8 | 13 | 160 | 0 | How does a restored checkpoint establish the expected root for the next height? |
| Network transport | 19 | 19 | 144 | 7 | When does a TCP alert reach the actual output sink? |
| Consensus | 20 | 21 | 193 | 4 | Which vote and timer transitions are absent from the panic-site inventory? |
| Node runtime and gossip | 15 | 18 | 277 | 1 | How do live peer sessions feed validated blocks into replay? |
| Block execution and state | 8 | 9 | 174 | 0 | Where does the canonical external root enter validation? |
| Action wire and signing | 12 | 14 | 110 | 2 | Which target calls construct and consume each signing digest? |
| Action dispatch and handlers | 11 | 11 | 279 | 0 | Which router arms still lack end-to-end handler evidence? |
| Exchange orchestration | 15 | 15 | 174 | 2 | How do block hooks propagate ledger updates and failures? |
| Order books and matching | 16 | 25 | 113 | 1 | Which matching paths preserve price and time priority across state changes? |
| Clearinghouses and risk | 24 | 28 | 156 | 1 | Which oracle and margin branches still lack adversarial fixtures? |
| Assets and fixed-point quantities | 19 | 19 | 74 | 2 | How do decimal rounding boundaries propagate into balance updates? |
| Fees and volume | 9 | 9 | 37 | 3 | Which fee and rebate transitions occur outside the mapped callers? |
| Vaults and subaccounts | 7 | 8 | 54 | 1 | Which follower-equity paths still lack target-grounded tests? |
| Bridge and withdrawals | 6 | 7 | 22 | 1 | How do withdrawal requests map to state transitions and errors? |
| HyperEVM execution | 10 | 10 | 43 | 0 | Where does the private EVM fork change transaction execution? |
| Staking and validator lifecycle | 8 | 8 | 78 | 0 | Which validator transitions fall outside the known call graph? |
| DEX registry | 3 | 3 | 12 | 0 | Which registry and exchange actions share the same code? |
| Remaining L1 state helpers | 6 | 8 | 40 | 2 | Which non-panicking state helpers belong to shared L1 code? |
| Info API | 4 | 4 | 19 | 0 | How are responses derived from synchronized positions? |
| EVM JSON-RPC | 7 | 7 | 47 | 0 | Which routed methods read independently validated EVM state? |
| Global configuration | 4 | 4 | 20 | 0 | Which generic serializers are instantiated outside the mapped unit? |
| **Total** | **309** | **345** | **2,654** | **56** | |

## How to interpret the estimate

The README uses a conservative planning estimate. Each milestone has the
same weight. We give partial work zero credit in this estimate even when it
provides useful evidence. This choice makes the estimate sensitive to how
the project divides its scope. It does not forecast time, cost or correctness.

| Milestones | Supported | Total | Basis |
| --- | ---: | ---: | --- |
| Component mapping, builds, behavior and identity | 10 | 92 | Four gates per component. The [December 11 review](../RE-001-node115-progress-review-2026-12-11/README.md#gate-status-finding) supported nine builds and one map. |
| Additional [delivery areas](../../../docs/SCOPE.md#source-built-network-node) | 0 | 9 | Count private forks, public dependencies, executable data, licensing, integration, Docker, network compatibility, sync and operations once each. The 92 gates already cover the first-party row. A supervisor is conditional. |
| Whole-ELF equivalence | 0 | 1 | The final [complete executable comparison](../../../docs/SCOPE.md#included-work) remains open. |
| **Project estimate** | **10** | **102** | **9.8%, rounded to about 10%** |

The nine build ratings carried forward are ABCI, action wire, action dispatch,
vaults, staking, DEX registry, L1 shared helpers, EVM RPC and constants. All
their registered top-level manifests passed locked checks in this run. The
constants mapping rating relies on the [selected code generation unit and data references](../RE-015-node115-constants-gate-closure/README.md).
The previous review describes uncertainty about generic implementations
elsewhere. Passing the cited tests again supports the earlier findings within
their original limits. We did not promote other gates based on build results.

The [registry](../../progress.json) still records 69 acceptances. All 23
component-wide function denominators remain unknown. Panic locations miss
code without a panic site, and passing offline fixtures leaves the full
behavior scope open. The [executable](../../../src/hl-node/src/main.rs)
handles dry runs but returns exit code 3 for live operation. The [earlier
container run](../RE-012-node115-gossip-file-reload/container-log.txt) and
current loopback tests demonstrate partial integration. We did not build
an image or test a public network in this review.

## Binary evidence

At `9b3363f8` the [comparison registry](https://github.com/lalalune/hyperliquid-source/blob/9b3363f8f6ed3930cad6e40d37522b03d433671a/research/catalogue/byte-coverage.json)
covers 29,794,690 of 83,719,936 executable `.text` bytes. Of the 76,843 aligned
windows, 53,130 match raw and 23,713 qualify only after the registered
relocation masks. The 50 candidates with different extents receive no credit.
First-party rows account for 1,787,370 bytes in 5,210 windows, including
146 raw-equal windows. Dependencies account for the other 28,007,320 bytes.
The 29,252,225 raw-equal byte positions represent 27.62% of the 105,896,032-byte
ELF. This snapshot leaves helper closure, data, vtables, unwind metadata and
the full image open.

* [Conditional runtime references](../RE-001-node115-blocking-references/README.md)
  reproduced all 20,406 original compiler bytes in a fresh build. Across the
  20 dispatch windows, resolving 503 operands raised raw equality from
  8,545 to 10,535 of 10,738 bytes. Each window retains three unplaced calls.
* The [CLI scope](../RE-012-node115-cli-version-labels/root-chain-scope/README.md),
  [writer switches](../RE-012-startup-output-settings-115/writer-switch-suffix/README.md)
  and [missing values](../RE-012-startup-output-settings-115/pending-run-values/README.md)
  replays reproduced the three saved transcripts exactly. The same six Rust
  tests exposed three failures at `c7a7abd44` and all passed after integration.
* The [TCP filter](../RE-012-node115-frame-read/tcp-critical-routing/README.md)
  at ELF VA `0x150b3d9` agreed on 512 cases and rejected four mutations.
  The [profiled lock callers](../RE-012-node115-lock-profiles/lock-tracking-origins/README.md)
  reached 11 disabled stores and rejected 44 mutations. Both transcripts
  matched byte for byte.
* The [checkpoint fixture](../RE-009-node115-checkpoint-replay-root-fixture/README.md)
  verified four prerequisite contracts, six hashed inputs and five negative
  controls. The review links refer to the prerequisites. Live root authority
  remains unresolved.

## Registration blocker

The generated README reported 309/308 (100.32%) registered Rust areas.
RE-001 could not use that count to identify missing coverage. The
[quantity adapter](../../../src/node115-quantity-preparation-adapter/Cargo.toml)
points at another directory's library. Counting all registrations against
source directories could hide an unregistered area. The catalogue now
intersects registered paths with actual Rust source directories. The
[regression test](../../../tests/test_node115_catalogue.py) first leaves
one of two directories unregistered, then registers it. The reported
fraction changes from 1/2 to 2/2 and the adapter stays in the path count.
The real tree has 308/308 source areas and 309 registrations.

## Reproduction and limitations

See the [offline output](offline.log) for the observed failures, controls
and selected results. Use Linux x86-64 with the pinned Git LFS inputs and
submodule commits, rustc 1.95.0, GCC 16.2.1, GNU binutils 2.47, Python
3.14.10 and Capstone 5.0.7. Cargo needs the locked sources cached locally.
Run from the repository root in a clean checkout. The unlocked checks can
create local lockfiles. Only tracked locks count as pinned.

```sh
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
make doctor verify index fde-index reproduce
python3 -B research/work-items/RE-001-node115-progress-review-2026-12-11/verify.py
python3 -B research/work-items/RE-009-node115-checkpoint-replay-root-fixture/verify.py --self-test
python3 -B -m unittest tests.test_node115_catalogue
make catalogue-check
```

For each row of `modules.tsv`, set `p` to its path and use the indicated
command. Separate target directories under `work/` keep build output local.

```sh
mkdir -p work/module-review
export CARGO_TARGET_DIR="$PWD/work/module-review/target"
# Additional opt-in synthetic LZ4 test for node115-abci
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml \
  --test checkpoint_compression -- --ignored --nocapture
# locked
cargo +1.95.0 test -j 2 --offline --locked --manifest-path "$p/Cargo.toml"
# unlocked, only when the source tree has no tracked lock at that path
cargo +1.95.0 test -j 2 --offline --manifest-path "$p/Cargo.toml"
# rustc
rustc +1.95.0 --edition=2021 --test "$p/lib.rs" -o work/module-review/test
work/module-review/test
```

Two initial failures required different commands. GCC 16 reported an
undeclared `uint64_t` in RocksDB 8.1.1. The retry supplied the missing
standard header. The four-word prefix needs its documented reader linked
explicitly. Its test uses the packet's frozen cases. Neither retry changes
the source or pins.

```sh
CXXFLAGS='-include cstdint' cargo +1.95.0 test -j 6 --offline --locked \
  --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml
out=work/module-review
rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=node115_u64_reader_state \
  src/node115-u64-reader-state/lib.rs -o "$out/libnode115_u64_reader_state.rlib"
rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=node115_four_word_prefix \
  src/node115-four-word-prefix/lib.rs --extern node115_u64_reader_state="$out/libnode115_u64_reader_state.rlib" \
  -o "$out/libnode115_four_word_prefix.rlib"
rustc +1.95.0 --edition=2021 --test research/work-items/RE-005-four-word-prefix-115/client_fixture.rs \
  --extern node115_u64_reader_state="$out/libnode115_u64_reader_state.rlib" \
  --extern node115_four_word_prefix="$out/libnode115_four_word_prefix.rlib" \
  -L dependency="$out" -o "$out/test"
"$out/test"
```

Each row of `gate-tests.tsv` uses `python3 -B -m unittest discover -s tests -p <filename> -v`.
The module and gate checks have a narrower scope than repository-wide
discovery. No gate change is requested. The next question is which functions
outside the panic-location scans belong to each component, starting with
the runtime paths that connect peer input to replay.

## Incoming changes after the snapshot

The [offline log](offline.log) includes separate controls for four incoming
PRs. [#8834](https://github.com/lalalune/hyperliquid-source/pull/8834) caught
malformed identities but initially rejected null recovery URLs. That stopped
recovery before the next item and blocked validation of pinned inputs.
Allowing the explicit null sentinel restored all 39 artifact checks and both
signature checks. The [tree destructor](../../../tools/two_tree_destructor_115.py)
and [hash](../../../tools/hash_entry_61c34a0_115.py) tests demonstrated
invalid model inputs at ELF VAs `0x5d50170` and `0x61c34a0`. The catalogue
control demonstrated that non-text component fields could pass validation.
The corrected input checks add no byte or gate credit. The generated README
tables follow the latest registry, so later comparisons can change the byte
totals relative to this dated snapshot.

## Additional modules

[Revision f5b2f7df](https://github.com/lalalune/hyperliquid-source/commit/f5b2f7dfe81c79478fd2de51c4021a5fc5a840db)
added three paths since the 309-path snapshot. We ran locked offline Cargo
tests on each, bringing the review to 312 paths and 2,659 passing Rust
test invocations. See the [supplementary output](offline.log).

| Registered path | Rust tests passed | Binary evidence and limits |
| --- | ---: | --- |
| [HyperEVM selector](../../../src/node115-evm-scaled-precompile-selector/) | 3 | [241-byte selector at 0x46a0eb0](../RE-011-node115-evm-scaled-precompile-selector-identity/README.md). Selecting a callback does not establish its execution. |
| [Spot balance guards](../../../src/node115-risk-spot-balance-guards/) | 0 | [Two guards at 0x3bf4fa0 and 0x3bf4950](../RE-007-node115-risk-spot-balance-guards/README.md). The user lookup and opaque calls remain open. |
| [EVM RPC field identifiers](../../../src/node115-evm-rpc-field-identifier-expecting/) | 2 | [Two formatting bodies at 0x174c730 and 0x17577e0](../RE-011-node115-evm-rpc-field-identifier-expecting-identity/README.md). These only write the expected field label. |

[The next snapshot](https://github.com/lalalune/hyperliquid-source/commit/ca769e18f843fe7824c545c19472d813a4df578b)
added [staking field visitors](../../../src/node115-staking-field-visitors/).
Both Rust tests and four Python checks passed. The [60 matched bodies](../RE-008-node115-staking-state-field-visitors/README.md)
cover field selection for 14 records. State transitions remain open. This
brings the review to **313 paths and 2,661 passing Rust test invocations**.
The component table above preserves the original snapshot.

The first three additions and the [five order-book windows](../RE-006-node115-orderbook-fde-rebuild/README.md)
invalidated two census checks. We verified the ten new windows against their
packet IDs before updating the expected first-party totals. The original
December 11 verifier also rejected the selector because it was registered
later. Its regression test now reconstructs the earlier registry, checks its
SHA-256 against the recorded digest, then runs the unchanged verifier and all
three negative controls. To replay the historical review on the newer tree,
use `python3 -B -m unittest tests.test_progress_review_2026_12_11`.

Full discovery exposed another interaction with #8834. Missing fields need
a specific diagnostic before shape checks. The missing-file test also needs
a well-formed digest to reach its intended check. With both corrected, all
39 artifact tests and 32 build-provenance tests passed on rerun.

### Integration checks

The repository-wide run reached file 422 of 1,854 before we stopped it
under disk pressure. It crossed multiple checkouts. The provenance and
snapshot failures were checked again in isolation. The ELF lookup failure
led to a broader check of manifest consumers. Fourteen of 51 checks failed
because the stricter reader rejected one-character digest placeholders or
changed a missing-field diagnostic. The fixtures now provide well-formed
digests where they need to reach lookup. The reader preserves the existing
missing-field message. All 51 passed on rerun, with no change to artifact
validation. These checks overlap the artifact and build-provenance groups.
See the [log](offline.log) and the [transport replay](../RE-012-node115-lock-profiles/README.md#delay-recorder-replay-on-december-13).
