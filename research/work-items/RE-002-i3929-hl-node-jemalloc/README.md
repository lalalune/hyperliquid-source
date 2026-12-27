# RE-002-i3929-hl-node-jemalloc: the delivered node allocates through #115's jemalloc

- Component ID: none (#3929 delivery areas 3 and 6: system libraries and the integrated executable)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: measured build: `src/hl-node` at origin/main `c7da829c53` plus this change; tests repeated at `b2feeec38f` plus this change
- Claim status: observation for the #115 slots, their readers and the function comparison. That the source is
  `tikv-jemallocator` 0.6.0 is an inference from its six calls; the jemalloc C source is established by
  [RE-002-node115-jemalloc-source-link](../RE-002-node115-jemalloc-source-link/README.md)
- Scope: the Rust global allocator of the `hl-node` program. Runtime options, allocator statistics, and the C and C++ code that
  calls glibc `malloc` in both files are not part of it. No gate and no byte window is requested.

## Question

`src/hl-node` declared no global allocator, so its Rust code called glibc `malloc` and `free`. What does #115 use, and does the
linked node come closer to #115 with the same allocator?

## What #115 does

`verify.py` reads this from the pinned executable. Eight `.got` slots hold an address in the jemalloc text run
`0x6349360..0x63efd55`. Six of them name exactly the functions that `GlobalAlloc for Jemalloc` calls in `tikv-jemallocator` 0.6.0:

| Function | `.got` slot | Address | `call` | `jmp` | `mov` |
| --- | --- | --- | ---: | ---: | ---: |
| `_rjem_malloc` | `0x64df480` | `0x6355830` | 19,402 | 1 | 271 |
| `_rjem_mallocx` | `0x64df590` | `0x63577f0` | 282 | 1 | 0 |
| `_rjem_calloc` | `0x64df598` | `0x6355900` | 56 | 0 | 4 |
| `_rjem_sdallocx` | `0x64df4a0` | `0x635de30` | 98,976 | 17,702 | 8,443 |
| `_rjem_realloc` | `0x64df588` | `0x635a7a0` | 511 | 1 | 0 |
| `_rjem_rallocx` | `0x64df580` | `0x635a790` | 45 | 1 | 0 |

The last three columns count reads of the slot from `.text` outside jemalloc, by a byte scan for the three encodings with that
displacement. No displacement that names a slot follows any other opcode. The two other slots (`0x64ee148`, `0x64ee150`) are
jemalloc's own page allocator callbacks. #115 has no string of the form `prof:true` or `lg_prof_sample:`, so no compiled-in
option string was found; environment and file options are open.

## Change

- `src/hl-node/src/main.rs`: `#[global_allocator]` is `tikv_jemallocator::Jemalloc` on Linux.
  [RE-002-i3929-hl-node-build-settings](../RE-002-i3929-hl-node-build-settings/README.md) later moved it to
  `src/node115-base/src/allocator.rs`, where #115 declares it.
- `src/hl-node/Cargo.toml`, `Cargo.lock`: `tikv-jemallocator` 0.6.0 with `profiling` and `stats`, the features of the build that
  reproduces #115's jemalloc text. It and `tikv-jemalloc-sys` 0.6.1 were already vendored with their licences under
  `src/node115-risk-spot-keyed-refresh/vendor`. Nothing was downloaded.

With this change the library crate and its tests kept the default allocator. Since the move they use jemalloc as well.

## Result in the linked node

Two unstripped builds, rustc 1.95.0, offline and locked, the same method and registry (25,657 first-party windows):

| | ThinLTO, glibc `malloc` | ThinLTO, jemalloc |
| --- | ---: | ---: |
| First-party functions equal to #115 outside address operands | 176 (76,747 B) of 3,674 | 398 (201,017 B) of 3,669 |
| ... and references correspond | 26 (8,174 B) | 25 (7,563 B) |
| Library functions (60 B or more) equal outside operands | 8,139 (4,504,043 B) | 10,947 (6,581,787 B) |
| Registered first-party windows reached, outside operands | 2,366 | 3,183 |
| Registered dependency windows reached, references correspond | 11,622 | 12,281 |
| #115 jemalloc functions present | 0 | 1,165 of 1,165 (675,903 B) |

By name, 174 more first-party functions (95,409 B) are equal (`gained.py`). 153 of them read one of the six slots themselves, and 167
exist in the build without jemalloc, where they have other bytes. The largest is the field visitor of the exchange `Action`
(`visit_bytes`, 15,524 B, #115 `0x2b99100`).

The two builds are not the same source: the first is origin/main `6f79356643`, the second `c7da829c53` plus this change. Two names are
lost, the `BlockOverrides` field visitor (611 B, #115 `0x299e410`) and a 74-byte `Action` `deserialize`. The first is why the
second row drops by one. `block_overrides.rs` did not change between the two; the cause was not traced.

The number whose references also correspond does not rise. The gained bodies call `serde` error constructors that still
differ, see "Remaining".

`verify.py --elf` compares the build function by function. In 119 fields jemalloc addresses its thread-local object by its
offset from the thread pointer, which is -4264 in #115 and -3856 in our build because the program's other thread-local data differs
in size. Those fields count as equal only when they name the same byte of the object. 119 is also the number of such fields
that the source link packet reports. The [linked-body measurement](../RE-002-i3929-linked-bodies-rerun/README.md) has no such
rule, so it still loses every pair that depends on one of those 54 jemalloc functions.

## Checks

Raw output is in `offline.log`.

- `verify.py --elf BUILD --self-test`: #115 facts, the build, and 8 controls (6 corruptions rejected, a TLS field at the same place accepted,
  one a byte off rejected).
- `cargo test` of `src/hl-node`: 1,175 pass and 1 fails at `b2feeec38f` plus this change (debug profile, 4 jobs). The failure is
  `verify_gossip`, `AddrInUse` in the test's own `TcpListener::bind`. Since `96e61e5e23` its tests share one loopback address and
  the fixed ports 4001 and 4002, so they collide when they run in parallel. With `--test-threads=1` it passes 7 of 7 in three runs, in parallel it
  failed in 11 of 11 more runs. Two earlier runs on older bases (`c7da829c53`, `40e8d27d29`), on a box with load 8 to 50, had other
  failures (1 and 4) that did not recur: `ops_resilience` (2 tests), a slow-client shutdown test and `client_blocks_qc_sync`.
  `ops_resilience` also failed in 2 of 3 runs alone and passed in the third; its 2 s limit is a known problem on a busy box.
  No run of the suite without this change was made for comparison.
- `cli.sh` of the four `send-slack-alert` packets, on the build without and with jemalloc: the output is the same except for the
  generated temporary file name. `check.py` of the six packets whose manifests pin changed files passes, and their pins are updated.
- `test_hl_node_notices_115` (the image notices include both new crates), docker delivery, RR-03 dependencies, first-party locks, link layout and
  bill of materials tests: 27 pass at `b2feeec38f` plus this change.
- `DT_NEEDED` of the build has the same 7 libraries as #115.

## Remaining

- The two-build Docker reproduction (RR-07) and the 7/7 `DT_NEEDED` record (RR-06) were made before this change. `DT_NEEDED` was
  read again here and is unchanged; the Docker builds were not repeated (no base image on this machine). The snapshots `sbom.json` (docker
  delivery) and `audit.json` (RR-03) predate it too: hl-node now locks two more packages. The builder image needs
  `make` and a C compiler for jemalloc's `configure`.
- Next causes that keep first-party bodies from a full reference match, from the same measurement: the thread-pointer offsets above, and
  `core::panic::Location` paths. `serde_json::error::make_error` has the same line and column in both files (501:25), but our path is
  the checkout's and #115's is `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/error.rs`.

## Replay

```sh
export CARGO_HOME=$(mktemp -d)
CARGO_PROFILE_RELEASE_STRIP=none CARGO_TARGET_DIR=$PWD/work/jem cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
p=research/work-items/RE-002-i3929-hl-node-jemalloc
python3 $p/verify.py --self-test                               # #115 side and controls
python3 $p/verify.py --elf work/jem/release/hl-node            # and a build
```

The captured node was not executed.
