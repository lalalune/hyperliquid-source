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

Updated hourly from `research/progress.json` and `research/catalogue/byte-coverage.json` at 2026-12-17 11:15 UTC on [`4c94964c80`](https://github.com/lalalune/hyperliquid-source/commit/4c94964c80e788935399037581c1f345efe43954). History: [tracker packet](research/work-items/RE-001-node115-swarm-progress-tracker/history.tsv).

- **Acceptance gates: 69/92 (75.00%).** The open gate of every component is `identity`. 0/23 components are complete.
- **Byte identity of #115 `.text`: 41,998,459/83,719,936 bytes raw-equal (50.165%)**, +3,155,045 bytes since the previous update. Compared bytes: 43,242,828 (51.652%).
- Unwind starts with a comparison window: 99,469/135,313 (73.51%). Commits on `main` in the last hour: 222.

Byte figures include open-source dependency windows; see the generated tables below for the first-party split. A raw-equal percentage over registered windows is not a full-component denominator.

| Component | Gates | Gate % | Compared bytes | Raw-equal bytes | Raw-equal % | Raw-equal windows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 3/4 | 75% | 3,157,074 | 2,986,350 | 94.59% | 245/3,168 |
| serialization | 3/4 | 75% | 41,873 | 41,170 | 98.32% | 91/149 |
| storage | 3/4 | 75% | 51,847 | 49,053 | 94.61% | 64/141 |
| transport | 3/4 | 75% | 62,629 | 60,534 | 96.65% | 86/140 |
| consensus | 3/4 | 75% | 191,440 | 180,180 | 94.12% | 117/638 |
| node-runtime | 3/4 | 75% | 89,230 | 84,628 | 94.84% | 139/377 |
| abci | 3/4 | 75% | 591,023 | 549,321 | 92.94% | 475/1,631 |
| action-wire | 3/4 | 75% | 877,765 | 806,197 | 91.85% | 468/1,583 |
| action-dispatch | 3/4 | 75% | 244,640 | 237,925 | 97.26% | 29/350 |
| exchange | 3/4 | 75% | 114,587 | 107,205 | 93.56% | 194/404 |
| orderbook | 3/4 | 75% | 143,377 | 135,129 | 94.25% | 224/476 |
| risk | 3/4 | 75% | 160,521 | 154,219 | 96.07% | 362/597 |
| assets | 3/4 | 75% | 133,665 | 124,138 | 92.87% | 111/400 |
| fees | 3/4 | 75% | 63,759 | 58,251 | 91.36% | 77/193 |
| vaults | 3/4 | 75% | 65,780 | 63,328 | 96.27% | 126/182 |
| bridge | 3/4 | 75% | 105,132 | 102,584 | 97.58% | 158/237 |
| evm | 3/4 | 75% | 458,655 | 433,370 | 94.49% | 148/263 |
| staking | 3/4 | 75% | 610,597 | 584,600 | 95.74% | 376/520 |
| dex-registry | 3/4 | 75% | 217,763 | 208,202 | 95.61% | 190/414 |
| l1-shared | 3/4 | 75% | 31,253 | 29,733 | 95.14% | 49/122 |
| info-api | 3/4 | 75% | 94,485 | 89,050 | 94.25% | 65/357 |
| evm-rpc | 3/4 | 75% | 69,027 | 62,247 | 90.18% | 110/230 |
| constants | 3/4 | 75% | 33,597 | 33,533 | 99.81% | 43/47 |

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

**354 active Rust implementation areas · 354 top-level Cargo manifests · 8124 #115 research work items.**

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
| Target .text bytes compared | 45,828,612/83,719,936 | 54.74038% |
| Target .text bytes raw-equal | 44,366,943/83,719,936 | 52.99448% |
| Target .text bytes relocation-qualified | 45,544,672/83,719,936 | 54.40123% |
| Whole-ELF bytes compared | 45,828,612/105,896,032 | 43.27699% |
| Whole-ELF bytes raw-equal | 44,366,943/105,896,032 | 41.89670% |
| First-party .text bytes compared | 8,204,767/83,719,936 | 9.80025% |
| Indexed unwind starts with a comparison window at the same address | 101,723/135,313 | 75.17607% |
| Component work areas with registered Rust paths | 23/23 | 100.00% |
| Active `src/` Rust areas registered in `components.json` | 354/354 | 100.00% |
| Research work items with top-level `MANIFEST.sha256`/`manifest.sha256` | 8,010/8,124 | 98.60% |
| Tracked research questions with reviewed evidence | 4/5 | 80.00% |

Gate percentages require acceptance of the full component scope.
Byte percentages cover the authenticated comparison registry, including dependencies;
they do not measure whole-node completion or remaining engineering effort.
Unwind starts (`make index`) are not a complete function census, and inventory/registration percentages do not claim component completion.

Registered bounded Rust work occurs in **23/23 component work areas**
(**357 implementation paths**, 100.00% of work areas). These are fragment registrations, not completed components.
Each fragment keeps its own #115 contract; an integrated node executable remains unaccepted.

<details open>
<summary><strong>Node #115 component acceptance</strong></summary>

**Node #115 reconstruction: 75.00% (69/92 accepted gates; 0/23 components complete).**

| Component | Target | Accepted gates | Milestones | Compared implementation bytes | Registered implementation windows |
| --- | --- | ---: | ---: | ---: | ---: |
| [Foundation utilities](docs/COMPONENTS.md#foundation) | Node #115 | 3/4 | 75% | 3,213,508 | 3,255 |
| [Serialization fork](docs/COMPONENTS.md#serialization) | Node #115 | 3/4 | 75% | 41,699 | 146 |
| [Storage and snapshots](docs/COMPONENTS.md#storage) | Node #115 | 3/4 | 75% | 49,649 | 112 |
| [Network transport](docs/COMPONENTS.md#transport) | Node #115 | 3/4 | 75% | 61,529 | 137 |
| [Consensus](docs/COMPONENTS.md#consensus) | Node #115 | 3/4 | 75% | 190,716 | 587 |
| [Node runtime and gossip](docs/COMPONENTS.md#node-runtime) | Node #115 | 3/4 | 75% | 88,936 | 374 |
| [Block execution and state](docs/COMPONENTS.md#abci) | Node #115 | 3/4 | 75% | 595,627 | 1,649 |
| [Action wire and signing](docs/COMPONENTS.md#action-wire) | Node #115 | 3/4 | 75% | 1,337,404 | 1,950 |
| [Action dispatch and handlers](docs/COMPONENTS.md#action-dispatch) | Node #115 | 3/4 | 75% | 246,038 | 353 |
| [Exchange orchestration](docs/COMPONENTS.md#exchange) | Node #115 | 3/4 | 75% | 115,648 | 394 |
| [Order books and matching](docs/COMPONENTS.md#orderbook) | Node #115 | 3/4 | 75% | 144,563 | 476 |
| [Clearinghouses and risk](docs/COMPONENTS.md#risk) | Node #115 | 3/4 | 75% | 159,072 | 596 |
| [Assets and fixed-point quantities](docs/COMPONENTS.md#assets) | Node #115 | 3/4 | 75% | 133,486 | 391 |
| [Fees and volume](docs/COMPONENTS.md#fees) | Node #115 | 3/4 | 75% | 64,509 | 194 |
| [Vaults and subaccounts](docs/COMPONENTS.md#vaults) | Node #115 | 3/4 | 75% | 65,479 | 181 |
| [Bridge and withdrawals](docs/COMPONENTS.md#bridge) | Node #115 | 3/4 | 75% | 107,597 | 232 |
| [HyperEVM execution](docs/COMPONENTS.md#evm) | Node #115 | 3/4 | 75% | 462,299 | 266 |
| [Staking and validator lifecycle](docs/COMPONENTS.md#staking) | Node #115 | 3/4 | 75% | 610,687 | 521 |
| [DEX registry](docs/COMPONENTS.md#dex-registry) | Node #115 | 3/4 | 75% | 309,182 | 427 |
| [Remaining L1 state helpers](docs/COMPONENTS.md#l1-shared) | Node #115 | 3/4 | 75% | 37,909 | 129 |
| [Info API](docs/COMPONENTS.md#info-api) | Node #115 | 3/4 | 75% | 95,081 | 356 |
| [EVM JSON-RPC](docs/COMPONENTS.md#evm-rpc) | Node #115 | 3/4 | 75% | 40,577 | 49 |
| [Global configuration](docs/COMPONENTS.md#constants) | Node #115 | 3/4 | 75% | 33,572 | 46 |

Accepted gates: **69/92**. Full-component byte and function denominators remain unmeasured.
Zero registered implementation comparisons do not mean zero correct code.

</details>

<details open>
<summary><strong>Node #115 binary comparisons</strong></summary>

Dependency windows count once in the target total and separately by source.
Their equality does not establish first-party or whole-node completion.

| Comparison | % of #115 `.text` | Raw matching bytes / compared | Raw-equal windows | Raw + relocation-qualified windows |
| --- | ---: | ---: | ---: | ---: |
| **Node #115 total** | 54.74038% | 44,366,943/45,828,612 (96.81%) | 68,256/101,736 (67.09%) | 100,730/101,736 (99.01%) |
| compiler-builtins | 0.00347% | 2,905/2,905 (100.00%) | 17/17 (100.00%) | 17/17 (100.00%) |
| native-libraries | 8.51966% | 7,132,652/7,132,652 (100.00%) | 12,346/12,346 (100.00%) | 12,346/12,346 (100.00%) |
| rust-alloc | 6.72916% | 5,541,895/5,633,649 (98.37%) | 5,502/8,827 (62.33%) | 8,637/8,827 (97.85%) |
| rust-core | 6.82776% | 5,623,572/5,716,193 (98.38%) | 9,445/14,708 (64.22%) | 14,412/14,708 (97.99%) |
| rust-std | 0.59871% | 483,811/501,243 (96.52%) | 593/1,168 (50.77%) | 1,159/1,168 (99.23%) |
| socket2 | 0.00054% | 454/454 (100.00%) | 2/2 (100.00%) | 2/2 (100.00%) |
| vendored-crates | 22.25794% | 17,870,317/18,634,331 (95.90%) | 36,501/51,845 (70.40%) | 51,337/51,845 (99.02%) |
| zstandard | 0.00289% | 2,418/2,418 (100.00%) | 2/2 (100.00%) | 2/2 (100.00%) |

Compared code: **45,828,612/83,719,936 .text bytes (54.74038%)**.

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
