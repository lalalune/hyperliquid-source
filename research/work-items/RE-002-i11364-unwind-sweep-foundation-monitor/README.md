# RE-001 #3906 and RE-002 #11364 · Production monitor frames

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a853167570a. Static analysis and offline compilation only.
Neither the captured executables nor the generated probes were run.

## What runs on each path?

[Startup](../RE-001-node115-foundation-production/) at 0x1534ed0 is
called via slot 0x64e0eb8 at 0x2aeb311 and 0x2cb6921. It detaches the
client thread and calls the named launcher at 0x15d6230. The periodic
thread calls through 0x64e11a0 at 0x15b91fd. Its [disk check](../RE-001-node115-foundation-disk/)
invokes the usage formatter via slot 0x64e11b0. The two functions
reference the argument cache's state word six times. Each reference uses
the symbol at 0x64f01c0 with ELF addend 20, reaching 0x64f01d8 after the
four-byte displacement.

The separate client adapter at 0x155f8d0 calls the 6,334-byte monitor at
0x1565f40 via slot 0x64e1178. At 0x1566881 the monitor calls the method at
+40. The [client table](../RE-001-i3906-dec25-production-watched/) at
0x63fe5b8 points to 0x1568840 at +24 and 0x1565360 at both +32 and +40.
The two watch-list functions and the monitor at 0x156776a use the same
iterator cleanup at 0x153e360. The matched cleanup symbol in this build
is for the in-place adapter over the owned entries. The original adapter
source and names of the table methods remain unknown.

| Function | #115 address | Bytes after placement | Fields |
|---|---|---:|---:|
| Startup | 0x1534ed0 | 283 | 15 |
| Periodic check | 0x155fae0 | 297 | 18 |
| Disk usage | 0x15643a0 | 630 | 18 |
| Watch list | 0x1565360 and 0x1568840 | 510 | 16 |
| Named task | 0x15d6230 | 224 | 16 |
| Shared cleanup, outside the six verdicts | 0x153e360 | 143 | 2 |

## Comparison and limits

The [records](records.json) retain raw compiler bodies, symbols, ELF
relocations and the six unwind fields. The [replay](replay.py) checks
the original production and disk source body digests and bindings. The
compiler labels omit LLVM numeric suffixes. Matching anonymous constants
ignores their partition hashes and preserves the constant ordinal. Only
four-byte fields are skipped for candidate selection. After [placement](placements.json)
all 2,087 bytes match, with no instruction or unwind padding mask.

The first watch-list and disk builds with 16 codegen units had four
extra call frame padding bytes in both watch-list copies and the disk
formatter. The three-unit incremental watch model and five-unit disk
build match exactly. The production driver predates the reference to
`crate::fod_age` in WatchedPath. The build imports the current base module
into a temporary driver and uses Rust 2024 for its let chains. The original
probe files are unchanged. The watch-list allocator shim deliberately
leaves allocator symbols unresolved and is only used for object comparison.

[Six unwind verdicts](results.tsv) cover already registered Foundation
functions. No identity credit for the client loop, recursive dependencies,
the complete vtables or the node's data layout. No gate change.

## Reproduction

From the repository root with cached dependencies. [Offline output](offline.log)
includes two builds and corruption controls for state offsets, call targets,
padding, missing copies and function boundaries.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-monitor
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_monitor_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
