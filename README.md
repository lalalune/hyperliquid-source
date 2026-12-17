# Hyperliquid Source

**Estimated overall project progress ≈ 10%** · [How we estimated it](#how-we-estimate-progress) · [Module review](research/work-items/RE-001-node115-progress-review-2026-12-13/README.md) · [Hourly swarm audit (2026-12-17)](research/work-items/RE-001-node115-progress-review-2026-12-17/README.md)

We’re reconstructing Linux x86-64 node #115 in open-source Rust. The goal is
a node built from source that can sync, validate and serve chain state in Docker.

The [offline executable](src/hl-node/) builds. Tests exercise checkpoint restore,
block replay, restart, TCP peer sync on loopback and local HTTP requests.
[Live sync and signing remain disabled](src/hl-node/src/main.rs). No component
has demonstrated complete code and data identity with the captured node.

[Progress](#progress) · [Target](#target-node-115) · [Source availability](#public-source-and-private-changes) · [Get started](#get-started) · [Task queue](docs/TASKS.md)

## Progress

<!-- node115-hourly:start -->
### Node #115 at 2026-12-17 04:05 UTC

**9.80% overall** under the [evidence review](research/work-items/RE-001-node115-progress-review-2026-12-17/README.md) · **10 of 102** milestones · **0 of 23** complete components.
[Snapshot at `357d1decb`](research/work-items/RE-001-node115-integration-20261217/hourly/20261217-0405/snapshot.json) · [Module data](research/work-items/RE-001-node115-integration-20261217/hourly/20261217-0405/modules.tsv) · [Linux logs](research/work-items/RE-001-node115-integration-20261217/linux/results.log)

The registry compares **30,433,948 / 83,719,936** code bytes (36.35209%).
**29,946,591** match without masks (35.76996% of `.text`, +209,958 since [the initial snapshot](https://github.com/lalalune/hyperliquid-source/commit/5c03735e278e53d954361ab5686127631f058399)).
First-party comparisons cover **2,070,174** bytes. The rest come from dependencies.
Since the [previous check](research/work-items/RE-001-node115-integration-20261217/hourly/20261217-0305/snapshot.json) at 2026-12-17 03:05 UTC, coverage changed by **+213,137** compared bytes and **+189,450** directly matching bytes.
First-party code accounts for **+182,860** of the direct matches gained.
**60,188 / 79,064** aligned windows match byte for byte. Unmasked differences remain in **1** aligned window (34 differing bytes). The [414-byte TCP greeting decoder](research/work-items/RE-012-node115-transport-greeting-decode/README.md) remains unmatched.

<details>
<summary>All 23 modules and their completion percentages</summary>

| Component | Supported gates | Registered gates | Rust tests¹ | Raw-equal / selected first-party bytes | Change in raw-equal bytes | Exact bodies / selected |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 0% | 75% | 309 | 546,695 / 577,222 | +139,108 | 157 / 787 |
| `serialization` | 0% | 75% | 169 | 13,123 / 14,253 | +89 | 6 / 62 |
| `storage` | 0% | 75% | 166 | 21,981 / 24,575 | +0 | 3 / 69 |
| `transport` | 0% | 75% | 162 | 20,257 / 22,461 | +890 | 30 / 79 |
| `consensus` | 0% | 75% | 217 | 92,361 / 101,979 | +7,541 | 0 / 278 |
| `node-runtime` | 0% | 75% | 296 | 20,247 / 23,255 | +0 | 2 / 111 |
| `abci` | 25% | 75% | 195 | 32,418 / 36,858 | +555 | 40 / 143 |
| `action-wire` | 25% | 75% | 134 | 228,921 / 241,615 | +13,605 | 1 / 672 |
| `action-dispatch` | 25% | 75% | 304 | 171,237 / 180,126 | +10,665 | 8 / 181 |
| `exchange` | 0% | 75% | 179 | 50,345 / 55,010 | +0 | 127 / 283 |
| `orderbook` | 0% | 75% | 131 | 100,047 / 111,830 | +0 | 0 / 421 |
| `risk` | 0% | 75% | 180 | 103,982 / 114,281 | +942 | 0 / 516 |
| `assets` | 0% | 75% | 84 | 48,128 / 53,119 | +0 | 3 / 249 |
| `fees` | 0% | 75% | 51 | 32,069 / 35,138 | +0 | 73 / 149 |
| `vaults` | 25% | 75% | 65 | 27,085 / 27,806 | +22 | 111 / 129 |
| `bridge` | 0% | 75% | 47 | 45,964 / 46,994 | +2,465 | 123 / 141 |
| `evm` | 0% | 75% | 63 | 35,517 / 39,122 | +473 | 1 / 155 |
| `staking` | 25% | 75% | 102 | 118,029 / 124,790 | +0 | 24 / 417 |
| `dex-registry` | 25% | 75% | 12 | 125,747 / 134,732 | +5,129 | 0 / 309 |
| `l1-shared` | 25% | 75% | 56 | 10,678 / 12,166 | +0 | 2 / 79 |
| `info-api` | 0% | 75% | 24 | 44,825 / 45,593 | +0 | 41 / 168 |
| `evm-rpc` | 25% | 75% | 68 | 13,146 / 14,404 | +1,376 | 2 / 24 |
| `constants` | 50% | 75% | 36 | 32,264 / 32,845 | +0 | 24 / 53 |

Each module has four gates for mapping, build, behavior and identity.
The supported column counts only fully evidenced gates in the reviewed estimate.
The registered column shows the decisions in [progress.json](research/progress.json).
The reviewed estimate adds nine delivery requirements and whole-ELF identity to the 92 component gates.
Byte and body counts apply only to compared ranges. Full module byte totals remain unknown.

¹ [Linux build results](research/work-items/RE-001-node115-integration-20261217/linux/components.tsv) at `0ab076917` cover 351 builds and 3,050 Rust test invocations.
Thirty builds have no tests. All 78 tests in the 33 cited Python files passed.
The [lockfile replay](research/work-items/RE-001-node115-integration-20261217/lock-replay/README.md) covers the five previously unlocked builds.

</details>
<!-- node115-hourly:end -->

### How we estimate progress

The **December 13, 2026** estimate counts **10 of 102 milestones** with equal
weight. It includes 92 component gates, nine additional [delivery requirements](docs/SCOPE.md#source-built-network-node)
and one whole-ELF comparison. It gives no partial credit and cannot predict
how much engineering time remains.

The [gate registry](research/progress.json) records **69/92 (75%)**. The
[December 11 evidence review](research/work-items/RE-001-node115-progress-review-2026-12-11/README.md#gate-status-finding)
found full support for nine build gates and one mapping gate. We used those
ten for the estimate and left the registry unchanged. The other 59 recorded
acceptances still need stronger evidence, especially complete function maps
and behavior checks against #115. All ten project-wide milestones remain open.

### Latest module review

The [December 13 review](research/work-items/RE-001-node115-progress-review-2026-12-13/README.md#component-results)
and [follow-up](research/work-items/RE-001-node115-progress-review-2026-12-13/README.md#additional-modules)
covered **23 components and 313 registered paths**. **2,661 Rust test invocations**
passed, along with **73 Python tests** cited by the component gates.
Some builds contain no tests, and some manifests lack committed lockfiles.

The new CLI tests cover where `--chain` is allowed, how writer switches
handle attached values and when a missing option value must produce an error.

The comparison registry covers about **36%** of the target’s `.text` section.
First-party comparisons account for roughly **2%** of that section.
Dependencies account for the rest of the compared bytes. The tables below
show the current measurements and the registry’s recorded gate decisions.

<!-- BEGIN SWARM TRACKER -->
## Live completion tracker

Updated hourly from `research/progress.json` and `research/catalogue/byte-coverage.json` at 2026-12-17 05:15 UTC on [`5b33415148`](https://github.com/lalalune/hyperliquid-source/commit/5b33415148ca7ace8966a8210e4de875dcdbfe0b). History: [tracker packet](research/work-items/RE-001-node115-swarm-progress-tracker/history.tsv).

- **Acceptance gates: 69/92 (75.00%).** The open gate of every component is `identity`. 0/23 components are complete.
- **Byte identity of #115 `.text`: 30,901,167/83,719,936 bytes raw-equal (36.910%)**, +656,486 bytes since the previous update. Compared bytes: 31,443,237 (37.558%).
- Unwind starts with a comparison window: 81,141/135,313 (59.97%). Commits on `main` in the last hour: 522.

Byte figures include open-source dependency windows; see the generated tables below for the first-party split. A raw-equal percentage over registered windows is not a full-component denominator.

| Component | Gates | Gate % | Compared bytes | Raw-equal bytes | Raw-equal % | Raw-equal windows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 3/4 | 75% | 597,917 | 564,973 | 94.49% | 164/910 |
| serialization | 3/4 | 75% | 16,616 | 16,380 | 98.58% | 64/73 |
| storage | 3/4 | 75% | 31,645 | 28,989 | 91.61% | 3/81 |
| transport | 3/4 | 75% | 24,879 | 22,382 | 89.96% | 32/89 |
| consensus | 3/4 | 75% | 111,955 | 107,275 | 95.82% | 116/302 |
| node-runtime | 3/4 | 75% | 26,255 | 22,911 | 87.26% | 8/123 |
| abci | 3/4 | 75% | 39,488 | 35,150 | 89.01% | 64/154 |
| action-wire | 3/4 | 75% | 295,205 | 282,474 | 95.69% | 391/684 |
| action-dispatch | 3/4 | 75% | 188,982 | 182,070 | 96.34% | 15/212 |
| exchange | 3/4 | 75% | 57,396 | 52,549 | 91.56% | 127/290 |
| orderbook | 3/4 | 75% | 120,065 | 112,706 | 93.87% | 165/436 |
| risk | 3/4 | 75% | 117,071 | 113,658 | 97.08% | 252/527 |
| assets | 3/4 | 75% | 57,516 | 52,129 | 90.63% | 3/263 |
| fees | 3/4 | 75% | 40,714 | 37,112 | 91.15% | 73/160 |
| vaults | 3/4 | 75% | 27,806 | 27,358 | 98.39% | 115/129 |
| bridge | 3/4 | 75% | 50,224 | 48,875 | 97.31% | 123/144 |
| evm | 3/4 | 75% | 58,507 | 56,102 | 95.89% | 144/189 |
| staking | 3/4 | 75% | 127,759 | 126,404 | 98.94% | 370/425 |
| dex-registry | 3/4 | 75% | 136,723 | 127,550 | 93.29% | 0/314 |
| l1-shared | 3/4 | 75% | 17,648 | 15,654 | 88.70% | 2/90 |
| info-api | 3/4 | 75% | 55,031 | 53,823 | 97.80% | 56/174 |
| evm-rpc | 3/4 | 75% | 14,404 | 13,146 | 91.27% | 2/24 |
| constants | 3/4 | 75% | 34,068 | 33,479 | 98.27% | 24/54 |

<!-- END SWARM TRACKER -->

<!-- BEGIN SWARM HOURLY AUDIT -->
### Hourly swarm progress audit (2026-12-17 05:13 UTC)

- **Target:** Linux x86-64 node #115 (`a6e2897cd051213d…`) at [`9cdb1113c`](https://github.com/lalalune/hyperliquid-source/commit/9cdb1113ce3a1745aa3a6ec58bfc99612c961772) · [Evidence packet](research/work-items/RE-001-node115-progress-review-2026-12-17/README.md) · [History](research/work-items/RE-001-node115-progress-review-2026-12-17/history.tsv)
- **Overall completion:** **10/102 (9.80%, ≈10%)** honest reviewed milestones (0/9 delivery, 0/1 whole-ELF) · **69/92 (75.00%)** gate registry (`identity` open on all 23/23 components; **0/23 complete**).
- **Target `.text` coverage:** **31,442,594/83,719,936 B (37.55688%, +1,240,128 B)** compared · **30,900,497 B (36.90937%, +1,163,864 B)** raw-equal · **2,247,231 B (2.68422%, +389,622 B)** first-party (2,300/5,844 raw-equal windows; 18 extent mismatches) · **81,138/135,313 (59.96320%)** unwind starts.
- **Velocity & fleet:** **538** commits on `main` in the last hour (1,962 since baseline `c3d6659cd`) · **23** open issues · **2** open PRs (1 merged in last hour) · **32/32** active CLI workers across 16×32GB Boat xlarge boxes.
<!-- END SWARM HOURLY AUDIT -->

<!-- BEGIN GENERATED PROGRESS -->
<!-- Generated by make catalogue from the active #115 tree and authenticated evidence. -->

![Node #115 progress](docs/assets/research-progress.svg)

**332 active Rust implementation areas · 332 top-level Cargo manifests · 7198 #115 research work items.**

These inventory counts describe available work, not completed components.

### Completion percentages

| Measure | Completed / scope | Percentage |
| --- | ---: | ---: |
| Accepted full-scope gates | 69/92 | 75.00% |
| Complete node components | 0/23 | 0.00% |
| Components fully mapped | 23/23 | 100.00% |
| Components fully built | 23/23 | 100.00% |
| Components with full behavioral validation | 23/23 | 100.00% |
| Components with full code/data identity | 0/23 | 0.00% |
| Target .text bytes compared | 32,152,625/83,719,936 | 38.40498% |
| Target .text bytes raw-equal | 31,562,099/83,719,936 | 37.69962% |
| Target .text bytes relocation-qualified | 32,150,206/83,719,936 | 38.40209% |
| Whole-ELF bytes compared | 32,152,625/105,896,032 | 30.36245% |
| Whole-ELF bytes raw-equal | 31,562,099/105,896,032 | 29.80480% |
| First-party .text bytes compared | 2,705,866/83,719,936 | 3.23204% |
| Indexed unwind starts with a comparison window at the same address | 83,022/135,313 | 61.35552% |
| Component work areas with registered Rust paths | 23/23 | 100.00% |
| Active `src/` Rust areas registered in `components.json` | 332/332 | 100.00% |
| Research work items with top-level `MANIFEST.sha256`/`manifest.sha256` | 7,081/7,198 | 98.37% |
| Tracked research questions with reviewed evidence | 4/5 | 80.00% |

Gate percentages require acceptance of the full component scope.
Byte percentages cover the authenticated comparison registry, including dependencies;
they do not measure whole-node completion or remaining engineering effort.
Unwind starts (`make index`) are not a complete function census, and inventory/registration percentages do not claim component completion.

Registered bounded Rust work occurs in **23/23 component work areas**
(**335 implementation paths**, 100.00% of work areas). These are fragment registrations, not completed components.
Each fragment keeps its own #115 contract; an integrated node executable remains unaccepted.

<details open>
<summary><strong>Node #115 component acceptance</strong></summary>

**Node #115 reconstruction: 75.00% (69/92 accepted gates; 0/23 components complete).**

| Component | Target | Accepted gates | Milestones | Compared implementation bytes | Registered implementation windows |
| --- | --- | ---: | ---: | ---: | ---: |
| [Foundation utilities](docs/COMPONENTS.md#foundation) | Node #115 | 3/4 | 75% | 656,008 | 1,005 |
| [Serialization fork](docs/COMPONENTS.md#serialization) | Node #115 | 3/4 | 75% | 16,616 | 73 |
| [Storage and snapshots](docs/COMPONENTS.md#storage) | Node #115 | 3/4 | 75% | 31,689 | 82 |
| [Network transport](docs/COMPONENTS.md#transport) | Node #115 | 3/4 | 75% | 26,281 | 90 |
| [Consensus](docs/COMPONENTS.md#consensus) | Node #115 | 3/4 | 75% | 114,396 | 306 |
| [Node runtime and gossip](docs/COMPONENTS.md#node-runtime) | Node #115 | 3/4 | 75% | 27,362 | 125 |
| [Block execution and state](docs/COMPONENTS.md#abci) | Node #115 | 3/4 | 75% | 260,736 | 1,007 |
| [Action wire and signing](docs/COMPONENTS.md#action-wire) | Node #115 | 3/4 | 75% | 410,904 | 1,018 |
| [Action dispatch and handlers](docs/COMPONENTS.md#action-dispatch) | Node #115 | 3/4 | 75% | 194,677 | 216 |
| [Exchange orchestration](docs/COMPONENTS.md#exchange) | Node #115 | 3/4 | 75% | 58,069 | 291 |
| [Order books and matching](docs/COMPONENTS.md#orderbook) | Node #115 | 3/4 | 75% | 123,917 | 453 |
| [Clearinghouses and risk](docs/COMPONENTS.md#risk) | Node #115 | 3/4 | 75% | 120,802 | 551 |
| [Assets and fixed-point quantities](docs/COMPONENTS.md#assets) | Node #115 | 3/4 | 75% | 60,396 | 275 |
| [Fees and volume](docs/COMPONENTS.md#fees) | Node #115 | 3/4 | 75% | 41,532 | 161 |
| [Vaults and subaccounts](docs/COMPONENTS.md#vaults) | Node #115 | 3/4 | 75% | 39,368 | 142 |
| [Bridge and withdrawals](docs/COMPONENTS.md#bridge) | Node #115 | 3/4 | 75% | 50,224 | 144 |
| [HyperEVM execution](docs/COMPONENTS.md#evm) | Node #115 | 3/4 | 75% | 58,507 | 189 |
| [Staking and validator lifecycle](docs/COMPONENTS.md#staking) | Node #115 | 3/4 | 75% | 151,546 | 428 |
| [DEX registry](docs/COMPONENTS.md#dex-registry) | Node #115 | 3/4 | 75% | 138,137 | 318 |
| [Remaining L1 state helpers](docs/COMPONENTS.md#l1-shared) | Node #115 | 3/4 | 75% | 21,121 | 94 |
| [Info API](docs/COMPONENTS.md#info-api) | Node #115 | 3/4 | 75% | 55,031 | 174 |
| [EVM JSON-RPC](docs/COMPONENTS.md#evm-rpc) | Node #115 | 3/4 | 75% | 14,404 | 24 |
| [Global configuration](docs/COMPONENTS.md#constants) | Node #115 | 3/4 | 75% | 34,143 | 57 |

Accepted gates: **69/92**. Full-component byte and function denominators remain unmeasured.
Zero registered implementation comparisons do not mean zero correct code.

</details>

<details open>
<summary><strong>Node #115 binary comparisons</strong></summary>

Dependency windows count once in the target total and separately by source.
Their equality does not establish first-party or whole-node completion.

| Comparison | % of #115 `.text` | Raw matching bytes / compared | Raw-equal windows | Raw + relocation-qualified windows |
| --- | ---: | ---: | ---: | ---: |
| **Node #115 total** | 38.40498% | 31,562,099/32,152,625 (98.16%) | 62,189/83,035 (74.89%) | 83,032/83,035 (100.00%) |
| compiler-builtins | 0.00347% | 2,905/2,905 (100.00%) | 17/17 (100.00%) | 17/17 (100.00%) |
| native-libraries | 8.51966% | 7,132,652/7,132,652 (100.00%) | 12,346/12,346 (100.00%) | 12,346/12,346 (100.00%) |
| rust-alloc | 5.91873% | 4,888,230/4,955,159 (98.65%) | 4,160/7,375 (56.41%) | 7,375/7,375 (100.00%) |
| rust-core | 6.01500% | 4,975,579/5,035,753 (98.81%) | 7,702/11,790 (65.33%) | 11,790/11,790 (100.00%) |
| rust-std | 0.54422% | 442,704/455,618 (97.17%) | 559/1,052 (53.14%) | 1,052/1,052 (100.00%) |
| socket2 | 0.00054% | 454/454 (100.00%) | 2/2 (100.00%) | 2/2 (100.00%) |
| vendored-crates | 14.16843% | 11,557,470/11,861,800 (97.43%) | 34,675/43,228 (80.21%) | 43,228/43,228 (100.00%) |
| zstandard | 0.00289% | 2,418/2,418 (100.00%) | 2/2 (100.00%) | 2/2 (100.00%) |

Compared code: **32,152,625/83,719,936 .text bytes (38.40498%)**.

All active findings bind to node #115. See [detailed progress](docs/PROGRESS.md)
and [source-built node acceptance](docs/SCOPE.md#source-built-network-node).

</details>
<!-- END GENERATED PROGRESS -->

## Target: node #115

**Node #115 is the only node implementation target**, authenticated by SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All active research, implementations, tests and PRs must advance this artifact.
Unvalidated retired work has been removed from the active tree and is recoverable
through Git history. [Migration provenance](research/migration.json) records the
retained shared helpers and the validated unsigned128 conversion and tagged-count migrations.

The captured visor is an optional static-analysis smoke fixture, not a second
node implementation project.

## Public source and private changes

**The upstream libraries are public. The exact node-specific versions and
modifications are a separate question.**

- **Reuse public code:** [Rust and its core library](https://github.com/rust-lang/rust),
  [compiler-builtins](https://github.com/rust-lang/compiler-builtins) and
  [Zstandard](https://github.com/meta/zstd) have public source and licenses.
  Match their exact revision, options and integration instead of reinventing them.
- **Recover private changes:** the binaries contain paths for forks of bincode,
  Hyper/TLS and EVM-related dependencies. Those paths establish build inputs,
  not public availability of the exact fork source. Public upstream code alone
  does not establish the contents of those exact forks.
- **Reconstruct node logic:** consensus, state execution, matching and other
  unavailable native-node code need independently authored implementations.
  New implementation must be independently authored or reused under an
  applicable source license; inferred unlicensed code cannot be copied.

That is why dependency byte matches are reported separately from component
completion. They validate reused code and build provenance; they do not finish
consensus or order matching. Public contracts and companion data tools have their
own scope and are not extra native-node components to reconstruct.

## Next delivery milestones

1. Resolve the remaining private forks, build flags and cross-component calls.
   Verify complete function and data inventories against #115.
2. Extend the offline replay checks to an independently verified checkpoint,
   peer handshake, block validation and state roots across restart.
3. Validate network compatibility, catch-up and API responses from synchronized
   state. Verify that the [runtime image](src/hl-node/Dockerfile) can sustain
   that workload and recover after restart.

Full-component acceptance, source/license closure and whole-ELF identity remain
separate requirements. See the [full release criteria](docs/SCOPE.md#source-built-network-node)
and [bounded task queue](docs/TASKS.md). The existing `.devcontainer` provides
research tools; it is not the node runtime image.

<details>
<summary><strong>Contribution and evidence requirements</strong></summary>

## Contribution focus

**All PRs, submissions and agent work must focus on completing the reverse
engineering of the node's code.** Contributions should hillclimb completion
through binary-backed findings, independently reconstructed Rust and validation
against the target. Show the concrete gap closed or evidence gained, even when
the result is partial and the component's acceptance gates remain unfinished.

Tooling, infrastructure, workflow and surrounding architecture changes are
accepted **only when an active reverse-engineering task is blocked**. Document
the blocker, make the smallest necessary fix, verify that the work can proceed,
and return to reverse engineering. **Window dressing, cosmetic cleanup and
inconsequential PRs or submissions will be closed**, as will supporting changes
without a demonstrated blocker. See [CONTRIBUTING.md](CONTRIBUTING.md) for the
acceptance policy and evidence requirements.

</details>

## Get started

Prerequisites: Git, Git LFS, Python 3.10+, ripgrep, GnuPG, GNU binutils
(`objdump` and `readelf` on PATH) and rustup. LLVM's `llvm-objdump` is useful
for further disassembly. On macOS, where `/usr/bin/objdump` is LLVM:

```sh
brew install git-lfs ripgrep gnupg llvm binutils rustup
export PATH="$(brew --prefix binutils)/bin:$(brew --prefix llvm)/bin:$PATH"
git clone --recurse-submodules https://github.com/lalalune/hyperliquid-source.git
cd hyperliquid-source
./scripts/setup.sh
make verify
make test
make catalogue-check
make doctor
make index
make reproduce
```

Setup installs Rust 1.94.1 and 1.95.0 via rustup, initializes pinned submodules,
and materializes Git LFS objects. It does not launch any captured executable.
For an existing clone, `make pull` materializes pinned source and binary inputs.
`make fetch` offers checksum-locked upstream recovery of missing artifact files;
mutable publisher URLs may no longer serve the pinned release, so LFS is preferred.

## Ghidra

The native analysis provider is Ghidra, accessed through pinned REA 6.8.0.
With Ghidra and a compatible JDK installed:

```sh
make rea-doctor                 # verify provider, Java and target availability
make rea-native-smoke           # decompile the visor entrypoint; reduced analysis
python3 tools/rea.py target 115  # verify the implementation target and full SHA-256
python3 tools/ghidra_plan.py --release 115  # print a digest-specific import command
```

For the desktop UI, set `GHIDRA_INSTALL_DIR` to your installation and run
`"$GHIDRA_INSTALL_DIR/ghidraRun"`. Keep projects under ignored `work/ghidra/`.
The smoke check performs static analysis; it does not run the captured binary
or establish full-node analysis or reconstruction completion. See
[REA setup and analysis profiles](docs/REA.md) and the
[scope and acceptance requirements](docs/SCOPE.md).

## Layout

- `artifacts/`: node #115, an optional visor analysis fixture, signatures and public key; binaries use Git LFS.
- `upstream/`: pinned official node tooling, contracts, block importer, EVM sync, order-book server and historical-data repositories.
- `tools/legacy/`: the preserved inventory parser required by reproducibility checks.
- `tools/artifacts.py`: integrity, download and isolated GPG verification.
- `research/imported/`: authenticated #115 and optional visor inventories and #115 dependency strings.
- `research/upstream-docs/`: collected documentation and repository inventories.
- `provenance/`: imported file hashes, artifact identities and source commit pins.
- `src/`: Rust reconstructions and the [offline node workspace](src/hl-node/).
- `research/catalogue/`: generated #115 component map and byte-comparison records.
- `research/progress.json`: reviewed acceptance gates; `make catalogue` regenerates tables.
- `work/`: ignored output from local analysis, unwind indices and Ghidra projects.

See [research status](research/STATUS.md), [toolchains](docs/TOOLCHAINS.md),
[reproducibility](docs/REPRODUCIBILITY.md) and [third-party notices](THIRD_PARTY_NOTICES.md).
REA is pinned locally: see [REA setup](docs/REA.md) for `make rea-install`,
`make rea-doctor`, `make rea-smoke` and the existing Codex connection.

New project work is MIT licensed; imported materials retain their original terms.
