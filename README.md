# Hyperliquid Source

**Estimated overall project progress ≈ 17%** · [How we estimated it](#how-we-estimate-progress) · [Module review](research/work-items/RE-001-node115-progress-review-2026-12-13/README.md) · [Hourly swarm audit (2026-12-17)](research/work-items/RE-001-node115-progress-review-2026-12-17/README.md)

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

Updated hourly from `research/progress.json` and `research/catalogue/byte-coverage.json` at 2026-12-17 12:15 UTC on [`e18684ab43`](https://github.com/lalalune/hyperliquid-source/commit/e18684ab439f79d907da0795de3b44c98184e51f). History: [tracker packet](research/work-items/RE-001-node115-swarm-progress-tracker/history.tsv).

- **Acceptance gates: 69/92 (75.00%).** The open gate of every component is `identity`. 0/23 components are complete.
- **Byte identity of #115 `.text`: 44,366,943/83,719,936 bytes raw-equal (52.994%)**, +2,368,484 bytes since the previous update. Compared bytes: 45,828,612 (54.740%).
- Unwind starts with a comparison window: 101,723/135,313 (75.18%). Commits on `main` in the last hour: 184.

Byte figures include open-source dependency windows; see the generated tables below for the first-party split. A raw-equal percentage over registered windows is not a full-component denominator.

| Component | Gates | Gate % | Compared bytes | Raw-equal bytes | Raw-equal % | Raw-equal windows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 3/4 | 75% | 3,213,508 | 3,038,584 | 94.56% | 245/3,255 |
| serialization | 3/4 | 75% | 41,699 | 41,030 | 98.40% | 91/146 |
| storage | 3/4 | 75% | 49,649 | 47,193 | 95.05% | 64/112 |
| transport | 3/4 | 75% | 61,529 | 59,551 | 96.79% | 86/137 |
| consensus | 3/4 | 75% | 190,716 | 179,969 | 94.36% | 117/587 |
| node-runtime | 3/4 | 75% | 88,936 | 84,388 | 94.89% | 139/374 |
| abci | 3/4 | 75% | 595,627 | 553,465 | 92.92% | 475/1,649 |
| action-wire | 3/4 | 75% | 1,337,404 | 1,206,177 | 90.19% | 468/1,950 |
| action-dispatch | 3/4 | 75% | 246,038 | 239,173 | 97.21% | 29/353 |
| exchange | 3/4 | 75% | 115,648 | 108,383 | 93.72% | 194/394 |
| orderbook | 3/4 | 75% | 144,563 | 136,187 | 94.21% | 224/476 |
| risk | 3/4 | 75% | 159,072 | 152,881 | 96.11% | 362/596 |
| assets | 3/4 | 75% | 133,486 | 123,937 | 92.85% | 111/391 |
| fees | 3/4 | 75% | 64,509 | 58,954 | 91.39% | 77/194 |
| vaults | 3/4 | 75% | 65,479 | 63,059 | 96.30% | 126/181 |
| bridge | 3/4 | 75% | 107,597 | 104,959 | 97.55% | 158/232 |
| evm | 3/4 | 75% | 462,299 | 436,718 | 94.47% | 148/266 |
| staking | 3/4 | 75% | 610,687 | 584,683 | 95.74% | 376/521 |
| dex-registry | 3/4 | 75% | 309,182 | 294,751 | 95.33% | 190/427 |
| l1-shared | 3/4 | 75% | 37,909 | 35,854 | 94.58% | 49/129 |
| info-api | 3/4 | 75% | 95,081 | 89,602 | 94.24% | 65/356 |
| evm-rpc | 3/4 | 75% | 40,577 | 35,909 | 88.50% | 11/49 |
| constants | 3/4 | 75% | 33,572 | 33,512 | 99.82% | 43/46 |

<!-- END SWARM TRACKER -->

<!-- BEGIN SWARM HOURLY AUDIT -->
### Hourly swarm progress audit (2026-12-17 12:13 UTC)

- **Target:** Linux x86-64 node #115 (`a6e2897cd051213d…`) at [`013162567`](https://github.com/lalalune/hyperliquid-source/commit/013162567185ea0c6ad3d5f5260b1d9706acf383) · [Evidence packet](research/work-items/RE-001-node115-progress-review-2026-12-17/README.md) · [History](research/work-items/RE-001-node115-progress-review-2026-12-17/history.tsv)
- **Overall completion:** **17/102 (16.67%, ≈17%)** honest reviewed milestones (16 build + 1 mapping independently verified; 0/9 delivery, 0/1 whole-ELF) · **69/92 (75.00%)** gate registry (`identity` open on all 23/23 components; **0/23 complete**).
- **Target `.text` coverage:** **45,828,612/83,719,936 B (54.74038%, +15,626,146 B)** compared · **44,366,943 B (52.99448%, +14,630,310 B)** raw-equal · **8,204,767 B (9.80025%, +6,347,158 B)** first-party (3,848/12,821 raw-equal windows; 18 extent mismatches) · **101,723/135,313 (75.17607%)** unwind starts.
- **Velocity & fleet:** **185** commits on `main` in the last hour (3,950 since baseline `c3d6659cd`) · **23** open issues · **2** open PRs (1 merged in last hour) · **32/32** active CLI workers across 16×32GB Boat xlarge boxes.
<!-- END SWARM HOURLY AUDIT -->

<!-- BEGIN GENERATED PROGRESS -->
<!-- Generated by make catalogue from the active #115 tree and authenticated evidence. -->

![Node #115 progress](docs/assets/research-progress.svg)

**356 active Rust implementation areas · 356 top-level Cargo manifests · 8169 #115 research work items.**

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
| Target .text bytes compared | 47,475,803/83,719,936 | 56.70788% |
| Target .text bytes raw-equal | 45,961,970/83,719,936 | 54.89967% |
| Target .text bytes relocation-qualified | 47,185,339/83,719,936 | 56.36094% |
| Whole-ELF bytes compared | 47,475,803/105,896,032 | 44.83247% |
| Whole-ELF bytes raw-equal | 45,961,970/105,896,032 | 43.40292% |
| First-party .text bytes compared | 9,283,265/83,719,936 | 11.08848% |
| Indexed unwind starts with a comparison window at the same address | 103,740/135,313 | 76.66669% |
| Component work areas with registered Rust paths | 23/23 | 100.00% |
| Active `src/` Rust areas registered in `components.json` | 356/356 | 100.00% |
| Research work items with top-level `MANIFEST.sha256`/`manifest.sha256` | 8,056/8,169 | 98.62% |
| Tracked research questions with reviewed evidence | 4/5 | 80.00% |

Gate percentages require acceptance of the full component scope.
Byte percentages cover the authenticated comparison registry, including dependencies;
they do not measure whole-node completion or remaining engineering effort.
Unwind starts (`make index`) are not a complete function census, and inventory/registration percentages do not claim component completion.

Registered bounded Rust work occurs in **23/23 component work areas**
(**359 implementation paths**, 100.00% of work areas). These are fragment registrations, not completed components.
Each fragment keeps its own #115 contract; an integrated node executable remains unaccepted.

<details open>
<summary><strong>Node #115 component acceptance</strong></summary>

**Node #115 reconstruction: 75.00% (69/92 accepted gates; 0/23 components complete).**

| Component | Target | Accepted gates | Milestones | Compared implementation bytes | Registered implementation windows |
| --- | --- | ---: | ---: | ---: | ---: |
| [Foundation utilities](docs/COMPONENTS.md#foundation) | Node #115 | 3/4 | 75% | 3,739,043 | 3,825 |
| [Serialization fork](docs/COMPONENTS.md#serialization) | Node #115 | 3/4 | 75% | 43,246 | 149 |
| [Storage and snapshots](docs/COMPONENTS.md#storage) | Node #115 | 3/4 | 75% | 49,649 | 112 |
| [Network transport](docs/COMPONENTS.md#transport) | Node #115 | 3/4 | 75% | 67,902 | 141 |
| [Consensus](docs/COMPONENTS.md#consensus) | Node #115 | 3/4 | 75% | 191,458 | 589 |
| [Node runtime and gossip](docs/COMPONENTS.md#node-runtime) | Node #115 | 3/4 | 75% | 108,892 | 405 |
| [Block execution and state](docs/COMPONENTS.md#abci) | Node #115 | 3/4 | 75% | 618,484 | 1,701 |
| [Action wire and signing](docs/COMPONENTS.md#action-wire) | Node #115 | 3/4 | 75% | 1,671,960 | 2,548 |
| [Action dispatch and handlers](docs/COMPONENTS.md#action-dispatch) | Node #115 | 3/4 | 75% | 250,381 | 367 |
| [Exchange orchestration](docs/COMPONENTS.md#exchange) | Node #115 | 3/4 | 75% | 112,330 | 377 |
| [Order books and matching](docs/COMPONENTS.md#orderbook) | Node #115 | 3/4 | 75% | 153,570 | 485 |
| [Clearinghouses and risk](docs/COMPONENTS.md#risk) | Node #115 | 3/4 | 75% | 161,573 | 599 |
| [Assets and fixed-point quantities](docs/COMPONENTS.md#assets) | Node #115 | 3/4 | 75% | 133,486 | 391 |
| [Fees and volume](docs/COMPONENTS.md#fees) | Node #115 | 3/4 | 75% | 66,903 | 197 |
| [Vaults and subaccounts](docs/COMPONENTS.md#vaults) | Node #115 | 3/4 | 75% | 70,863 | 191 |
| [Bridge and withdrawals](docs/COMPONENTS.md#bridge) | Node #115 | 3/4 | 75% | 111,496 | 241 |
| [HyperEVM execution](docs/COMPONENTS.md#evm) | Node #115 | 3/4 | 75% | 462,751 | 267 |
| [Staking and validator lifecycle](docs/COMPONENTS.md#staking) | Node #115 | 3/4 | 75% | 629,425 | 530 |
| [DEX registry](docs/COMPONENTS.md#dex-registry) | Node #115 | 3/4 | 75% | 378,504 | 447 |
| [Remaining L1 state helpers](docs/COMPONENTS.md#l1-shared) | Node #115 | 3/4 | 75% | 37,909 | 129 |
| [Info API](docs/COMPONENTS.md#info-api) | Node #115 | 3/4 | 75% | 146,491 | 410 |
| [EVM JSON-RPC](docs/COMPONENTS.md#evm-rpc) | Node #115 | 3/4 | 75% | 40,577 | 49 |
| [Global configuration](docs/COMPONENTS.md#constants) | Node #115 | 3/4 | 75% | 36,372 | 47 |

Accepted gates: **69/92**. Full-component byte and function denominators remain unmeasured.
Zero registered implementation comparisons do not mean zero correct code.

</details>

<details open>
<summary><strong>Node #115 binary comparisons</strong></summary>

Dependency windows count once in the target total and separately by source.
Their equality does not establish first-party or whole-node completion.

| Comparison | % of #115 `.text` | Raw matching bytes / compared | Raw-equal windows | Raw + relocation-qualified windows |
| --- | ---: | ---: | ---: | ---: |
| **Node #115 total** | 56.70788% | 45,961,970/47,475,803 (96.81%) | 68,122/103,753 (65.66%) | 102,719/103,753 (99.00%) |
| compiler-builtins | 0.00347% | 2,905/2,905 (100.00%) | 17/17 (100.00%) | 17/17 (100.00%) |
| native-libraries | 8.51966% | 7,132,652/7,132,652 (100.00%) | 12,346/12,346 (100.00%) | 12,346/12,346 (100.00%) |
| rust-alloc | 6.73570% | 5,546,790/5,639,123 (98.36%) | 5,494/8,851 (62.07%) | 8,661/8,851 (97.85%) |
| rust-core | 6.85922% | 5,647,108/5,742,537 (98.34%) | 9,430/14,880 (63.37%) | 14,584/14,880 (98.01%) |
| rust-std | 0.59138% | 478,070/495,106 (96.56%) | 593/1,166 (50.86%) | 1,157/1,166 (99.23%) |
| socket2 | 0.00054% | 454/454 (100.00%) | 2/2 (100.00%) | 2/2 (100.00%) |
| vendored-crates | 22.90654% | 18,358,322/19,177,343 (95.73%) | 36,140/52,292 (69.11%) | 51,756/52,292 (98.97%) |
| zstandard | 0.00289% | 2,418/2,418 (100.00%) | 2/2 (100.00%) | 2/2 (100.00%) |

Compared code: **47,475,803/83,719,936 .text bytes (56.70788%)**.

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
