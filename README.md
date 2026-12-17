# Hyperliquid Source

**Estimated overall project progress ≈ 74%** · [How we estimated it](#how-we-estimate-progress) · [Module review](research/work-items/RE-001-node115-progress-review-2026-12-13/README.md) · [Hourly swarm audit (2026-12-17)](research/work-items/RE-001-node115-progress-review-2026-12-17/README.md)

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

Updated hourly from `research/progress.json` and `research/catalogue/byte-coverage.json` at 2026-12-17 15:16 UTC on [`ba90129004`](https://github.com/lalalune/hyperliquid-source/commit/ba90129004c2c3b66cc2c4ffe8f8afbcf734c659). History: [tracker packet](research/work-items/RE-001-node115-swarm-progress-tracker/history.tsv).

- **Acceptance gates: 69/92 (75.00%).** The open gate of every component is `identity`. 0/23 components are complete.
- **Byte identity of #115 `.text`: 50,063,749/83,719,936 bytes raw-equal (59.799%)**, +1,857,424 bytes since the previous update. Compared bytes: 51,862,324 (61.947%).
- Unwind starts with a comparison window: 107,252/135,313 (79.26%). Commits on `main` in the last hour: 202.

Byte figures include open-source dependency windows; see the generated tables below for the first-party split. A raw-equal percentage over registered windows is not a full-component denominator.

| Component | Gates | Gate % | Compared bytes | Raw-equal bytes | Raw-equal % | Raw-equal windows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 3/4 | 75% | 4,731,930 | 4,466,159 | 94.38% | 276/4,436 |
| serialization | 3/4 | 75% | 46,074 | 45,244 | 98.20% | 91/156 |
| storage | 3/4 | 75% | 50,599 | 48,008 | 94.88% | 64/113 |
| transport | 3/4 | 75% | 69,463 | 67,076 | 96.56% | 86/147 |
| consensus | 3/4 | 75% | 227,168 | 215,529 | 94.88% | 183/627 |
| node-runtime | 3/4 | 75% | 127,107 | 121,103 | 95.28% | 160/451 |
| abci | 3/4 | 75% | 632,345 | 603,018 | 95.36% | 499/1,748 |
| action-wire | 3/4 | 75% | 2,078,126 | 1,920,444 | 92.41% | 535/2,704 |
| action-dispatch | 3/4 | 75% | 282,005 | 276,532 | 98.06% | 48/421 |
| exchange | 3/4 | 75% | 218,834 | 206,939 | 94.56% | 212/404 |
| orderbook | 3/4 | 75% | 235,996 | 221,803 | 93.99% | 226/517 |
| risk | 3/4 | 75% | 203,437 | 195,478 | 96.09% | 363/631 |
| assets | 3/4 | 75% | 206,335 | 192,876 | 93.48% | 111/403 |
| fees | 3/4 | 75% | 150,768 | 140,674 | 93.30% | 77/228 |
| vaults | 3/4 | 75% | 90,131 | 86,040 | 95.46% | 126/200 |
| bridge | 3/4 | 75% | 179,197 | 174,555 | 97.41% | 164/260 |
| evm | 3/4 | 75% | 463,791 | 446,000 | 96.16% | 148/269 |
| staking | 3/4 | 75% | 633,448 | 619,333 | 97.77% | 384/532 |
| dex-registry | 3/4 | 75% | 442,729 | 419,791 | 94.82% | 190/462 |
| l1-shared | 3/4 | 75% | 72,532 | 68,949 | 95.06% | 50/138 |
| info-api | 3/4 | 75% | 172,526 | 166,433 | 96.47% | 78/417 |
| evm-rpc | 3/4 | 75% | 59,894 | 55,459 | 92.60% | 19/70 |
| constants | 3/4 | 75% | 36,372 | 36,114 | 99.29% | 43/47 |

<!-- END SWARM TRACKER -->

<!-- BEGIN SWARM HOURLY AUDIT -->
### Hourly swarm progress audit (2026-12-17 16:12 UTC)

- **Target:** Linux x86-64 node #115 (`a6e2897cd051213d…`) at [`32add7630`](https://github.com/lalalune/hyperliquid-source/commit/32add7630b3c6a616b5a9bdcc01871a770452b85) · [Evidence packet](research/work-items/RE-001-node115-progress-review-2026-12-17/README.md) · [History](research/work-items/RE-001-node115-progress-review-2026-12-17/history.tsv)
- **Overall completion:** **75/102 (73.53%, ≈74%)** honest reviewed milestones (23 build + 23 mapping + 23 behavior + 1 identity + 5/9 delivery (RR-05, RR-06, RR-07, RR-09, RR-10; +RR-11 conditional) independently verified; **1/23 complete** (`constants`); 0/1 whole-ELF) · **70/92 (76.09%)** gate registry (1/23 identity; 1/23 complete components).
- **Target `.text` coverage:** **52,336,670/83,719,936 B (62.51399%, +22,134,204 B)** compared · **50,503,930 B (60.32486%, +20,767,297 B)** raw-equal · **11,756,786 B (14.04299%, +9,899,177 B)** first-party (4,138/15,773 raw-equal windows; 16 extent mismatches) · **108,076/135,313 (79.87111%)** unwind starts.
- **Velocity & fleet:** **114** commits on `main` in the last hour (4,693 since baseline `c3d6659cd`) · **23** open issues · **12** open PRs (1 merged in last hour) · **31/31** active CLI workers across 16×32GB Boat xlarge boxes.
<!-- END SWARM HOURLY AUDIT -->

<!-- BEGIN GENERATED PROGRESS -->
<!-- Generated by make catalogue from the active #115 tree and authenticated evidence. -->

![Node #115 progress](docs/assets/research-progress.svg)

**361 active Rust implementation areas · 361 top-level Cargo manifests · 8437 #115 research work items.**

These inventory counts describe available work, not completed components.

### Completion percentages

| Measure | Completed / scope | Percentage |
| --- | ---: | ---: |
| Accepted full-scope gates | 70/92 | 76.09% |
| Complete node components | 1/23 | 4.35% |
| Components fully mapped | 23/23 | 100.00% |
| Components fully built | 23/23 | 100.00% |
| Components with full behavioral validation | 23/23 | 100.00% |
| Components with full code/data identity | 1/23 | 4.35% |
| Target .text bytes compared | 52,336,670/83,719,936 | 62.51399% |
| Target .text bytes raw-equal | 50,503,930/83,719,936 | 60.32486% |
| Target .text bytes relocation-qualified | 52,077,552/83,719,936 | 62.20448% |
| Whole-ELF bytes compared | 52,336,670/105,896,032 | 49.42269% |
| Whole-ELF bytes raw-equal | 50,503,930/105,896,032 | 47.69199% |
| First-party .text bytes compared | 11,756,786/83,719,936 | 14.04299% |
| Indexed unwind starts with a comparison window at the same address | 108,076/135,313 | 79.87111% |
| Component work areas with registered Rust paths | 23/23 | 100.00% |
| Active `src/` Rust areas registered in `components.json` | 361/361 | 100.00% |
| Research work items with top-level `MANIFEST.sha256`/`manifest.sha256` | 8,324/8,437 | 98.66% |
| Tracked research questions with reviewed evidence | 4/5 | 80.00% |

Gate percentages require acceptance of the full component scope.
Byte percentages cover the authenticated comparison registry, including dependencies;
they do not measure whole-node completion or remaining engineering effort.
Unwind starts (`make index`) are not a complete function census, and inventory/registration percentages do not claim component completion.

Registered bounded Rust work occurs in **23/23 component work areas**
(**364 implementation paths**, 100.00% of work areas). These are fragment registrations, not completed components.
Each fragment keeps its own #115 contract; an integrated node executable remains unaccepted.

<details open>
<summary><strong>Node #115 component acceptance</strong></summary>

**Node #115 reconstruction: 76.09% (70/92 accepted gates; 1/23 components complete).**

| Component | Target | Accepted gates | Milestones | Compared implementation bytes | Registered implementation windows |
| --- | --- | ---: | ---: | ---: | ---: |
| [Foundation utilities](docs/COMPONENTS.md#foundation) | Node #115 | 3/4 | 75% | 4,823,548 | 4,570 |
| [Serialization fork](docs/COMPONENTS.md#serialization) | Node #115 | 3/4 | 75% | 49,952 | 162 |
| [Storage and snapshots](docs/COMPONENTS.md#storage) | Node #115 | 3/4 | 75% | 51,726 | 119 |
| [Network transport](docs/COMPONENTS.md#transport) | Node #115 | 3/4 | 75% | 74,027 | 166 |
| [Consensus](docs/COMPONENTS.md#consensus) | Node #115 | 3/4 | 75% | 228,203 | 636 |
| [Node runtime and gossip](docs/COMPONENTS.md#node-runtime) | Node #115 | 3/4 | 75% | 132,148 | 466 |
| [Block execution and state](docs/COMPONENTS.md#abci) | Node #115 | 3/4 | 75% | 639,158 | 1,756 |
| [Action wire and signing](docs/COMPONENTS.md#action-wire) | Node #115 | 3/4 | 75% | 2,138,632 | 2,765 |
| [Action dispatch and handlers](docs/COMPONENTS.md#action-dispatch) | Node #115 | 3/4 | 75% | 393,060 | 478 |
| [Exchange orchestration](docs/COMPONENTS.md#exchange) | Node #115 | 3/4 | 75% | 220,466 | 408 |
| [Order books and matching](docs/COMPONENTS.md#orderbook) | Node #115 | 3/4 | 75% | 239,560 | 532 |
| [Clearinghouses and risk](docs/COMPONENTS.md#risk) | Node #115 | 3/4 | 75% | 203,437 | 631 |
| [Assets and fixed-point quantities](docs/COMPONENTS.md#assets) | Node #115 | 3/4 | 75% | 208,024 | 429 |
| [Fees and volume](docs/COMPONENTS.md#fees) | Node #115 | 3/4 | 75% | 152,142 | 232 |
| [Vaults and subaccounts](docs/COMPONENTS.md#vaults) | Node #115 | 3/4 | 75% | 90,131 | 200 |
| [Bridge and withdrawals](docs/COMPONENTS.md#bridge) | Node #115 | 3/4 | 75% | 189,202 | 273 |
| [HyperEVM execution](docs/COMPONENTS.md#evm) | Node #115 | 3/4 | 75% | 463,791 | 269 |
| [Staking and validator lifecycle](docs/COMPONENTS.md#staking) | Node #115 | 3/4 | 75% | 634,415 | 535 |
| [DEX registry](docs/COMPONENTS.md#dex-registry) | Node #115 | 3/4 | 75% | 482,158 | 472 |
| [Remaining L1 state helpers](docs/COMPONENTS.md#l1-shared) | Node #115 | 3/4 | 75% | 72,532 | 138 |
| [Info API](docs/COMPONENTS.md#info-api) | Node #115 | 3/4 | 75% | 172,526 | 417 |
| [EVM JSON-RPC](docs/COMPONENTS.md#evm-rpc) | Node #115 | 3/4 | 75% | 61,576 | 72 |
| [Global configuration](docs/COMPONENTS.md#constants) | Node #115 | 4/4 | 100% | 36,372 | 47 |

Accepted gates: **70/92**. Full-component byte and function denominators remain unmeasured.
Zero registered implementation comparisons do not mean zero correct code.

</details>

<details open>
<summary><strong>Node #115 binary comparisons</strong></summary>

Dependency windows count once in the target total and separately by source.
Their equality does not establish first-party or whole-node completion.

| Comparison | % of #115 `.text` | Raw matching bytes / compared | Raw-equal windows | Raw + relocation-qualified windows |
| --- | ---: | ---: | ---: | ---: |
| **Node #115 total** | 62.51399% | 50,503,930/52,336,670 (96.50%) | 68,401/108,089 (63.28%) | 107,171/108,089 (99.15%) |
| compiler-builtins | 0.00347% | 2,905/2,905 (100.00%) | 17/17 (100.00%) | 17/17 (100.00%) |
| native-libraries | 8.51966% | 7,132,652/7,132,652 (100.00%) | 12,346/12,346 (100.00%) | 12,346/12,346 (100.00%) |
| rust-alloc | 6.91159% | 5,684,296/5,786,381 (98.24%) | 5,515/9,083 (60.72%) | 8,926/9,083 (98.27%) |
| rust-core | 7.15289% | 5,871,344/5,988,392 (98.05%) | 9,521/15,755 (60.43%) | 15,490/15,755 (98.32%) |
| rust-std | 0.59158% | 478,209/495,272 (96.55%) | 595/1,173 (50.72%) | 1,164/1,173 (99.23%) |
| socket2 | 0.00054% | 454/454 (100.00%) | 2/2 (100.00%) | 2/2 (100.00%) |
| vendored-crates | 25.28837% | 20,215,608/21,171,410 (95.49%) | 36,265/53,938 (67.23%) | 53,452/53,938 (99.10%) |
| zstandard | 0.00289% | 2,418/2,418 (100.00%) | 2/2 (100.00%) | 2/2 (100.00%) |

Compared code: **52,336,670/83,719,936 .text bytes (62.51399%)**.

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
