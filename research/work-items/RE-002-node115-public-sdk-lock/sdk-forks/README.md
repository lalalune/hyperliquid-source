# Public Rust SDK fork Cargo manifests and locks

The December 11, 2026 GitHub snapshot contained 259 public forks of the official Rust SDK. Across their default branches, the nine distinct Cargo lockfiles each disagree with node #115 on at least ten of its 18 explicitly versioned vendor directories. The 43 distinct Cargo manifests declare no dependency patches, replacements or workspaces. This survey supplies no production node manifest, lockfile or source revision for the eight fork directories observed in the binary. [Official SDK at the captured revision](https://github.com/hyperliquid-dex/hyperliquid-rust-sdk/tree/fafdbc2e3e5cc0bf1bda31dc49e2b0317bf6233c)

## Repository and package identity

GitHub's fork connection returned 75, 75, 75 and 34 distinct repositories on successive pages, ordered by creation time. The 259 fork default refs resolve to 116 distinct commit IDs and 110 distinct root tree IDs. Each complete recursive tree has one root Cargo.toml. Twenty-two forks also have a root Cargo.lock. The other 237 lack a lockfile. The upstream reference shares a tree with a fork and has no lockfile. None of the 110 trees contains a Git submodule or a path component named `z_forks` or `z_vendor`. The pinned snapshot records the repository, default branch, commit and root tree for each entry. [Snapshot](default-refs.json)

Of the 43 distinct manifests, 37 identify the package as `hyperliquid_rust_sdk`. The other six declare `hyperliquid-rust-sdk`, `hyperliquid_rust_sdk_custom`, `hyperliquid_rust_sdk_extended`, `hyperliquid_rust_sdk_toaster`, `hyperliquid_sdk` or `hl_ranger`. Thirty-eight record the official SDK repository URL, four record fork URLs and one omits the repository field. Explicit binary targets include market order, transfer and WebSocket client examples. The review includes aliased, build, development and platform-specific dependencies. No manifest declares a Git, local path or alternative registry dependency, or a dependency named for one of the eight node fork directories. [Per-manifest records](comparison.json)

## Comparison against node #115

The verifier hashes the Linux x86-64 ELF to SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` and checks all 131 recorded vendor directory literals and eight fork directory literals directly in that file. The 131 vendor directories represent 124 distinct crate names. Eighteen directory names contain explicit versions. The table counts literal version equality with at least one lock row. Unversioned directory names contribute only to name overlap. [Vendor inventory](../../RE-002-node115-vendor-inventory/inventory.json)

| Lock Git blob prefix | Forks | Package rows | Shared vendor names / 124 | Matching versioned directories / 18 |
| --- | ---: | ---: | ---: | ---: |
| 34fe854f | 3 | 336 | 60 | 3 |
| 48bacf4d | 1 | 606 | 93 | 8 |
| 4fb0241d | 3 | 344 | 61 | 3 |
| 5016e7bd | 8 | 344 | 61 | 3 |
| 503f5e84 | 3 | 336 | 60 | 3 |
| 6b1a6c61 | 1 | 351 | 61 | 3 |
| 9cc28d26 | 1 | 344 | 61 | 3 |
| 9d1200d4 | 1 | 393 | 67 | 3 |
| a4bfff1f | 1 | 325 | 56 | 3 |

The Astraly Labs fork has the greatest overlap. Its lock contains socket2 0.5.10 and 0.6.0. Node #115 records socket2 0.4.10 and 0.5.7. The same lock includes hashbrown 0.12.3, 0.14.5, 0.15.5 and 0.16.0, missing the node's 0.15.2 and 0.16.1. Each of the nine locks has exactly one package without a source field, named either `hyperliquid_rust_sdk` or `hyperliquid-rust-sdk`. Every other row records the crates.io registry. No locked package name equals any of the eight node fork directory names. The fork directory name alone cannot identify a package distributed under an upstream name. [Astraly Labs lock](https://github.com/astraly-labs/hyperliquid-rust-sdk/blob/95a549b997b65bef84c1b018da7a09eab23a1e8d/Cargo.lock)

Two of the 22 lock-bearing forks, Adriy1 and itoonx, declare SDK version 0.2.2 in their manifests and 0.2.1 in their lockfile root. In the remaining 20 the lock root agrees with the manifest name and version. The survey covers the captured SDK fork default trees. Historical refs, independent repositories, private sources and original node build inputs remain outside this evidence. [All version comparisons and Git blob IDs](comparison.json)

## Replay

Run these commands from the project root with Python 3.11 or newer and the captured cache. Each recursive response's Git tree and all advertised subtrees are recomputed from names, modes and child object IDs. Cargo blob IDs are independently recalculated from their bytes before TOML parsing. The two corruption checks omit the upstream manifest from a tree and change one byte in a Cargo blob. Both must fail verification. The mapping from GitHub's default ref and commit to its root tree comes from the captured GraphQL pages.

```sh
packet=research/work-items/RE-002-node115-public-sdk-lock/sdk-forks
cache=work/dep-pr-review/public-forks
python3 -B "$packet/compare.py" --cache "$cache" --snapshot-from-pages | cmp "$packet/default-refs.json" -
python3 -B "$packet/compare.py" --cache "$cache" | cmp "$packet/comparison.json" -
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

With no local trees or blobs, pass `--fetch` and a writable cache directory to the second command to retrieve the pinned Git objects through the GitHub CLI. The saved default refs suffice for that replay. The first command additionally requires the four original API response pages. Fetched Cargo files are parsed as data.
