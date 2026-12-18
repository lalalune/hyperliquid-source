# RE-001 / #11391: clang stamp supplied by bundled compiler-builtins

Component: foundation/build provenance; parent issue #3929. Target: Linux x86-64
node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`. Final fetch:
`9c21f0823fa90faa4e4fbad45ffc54163eabf59c`; target and the build-plan,
std-census and CRT source-link reference packets were unchanged between them.
Only this new packet is changed. Prior branch/commits are preserved.

## Finding and significance

**A concrete source of the exact clang stamp is Rust 1.95.0's precompiled
compiler-builtins member `45c91108d938afe8-popcountdi2.o`.** Its complete
98-byte `__popcountdi2` symbol matches node VA `[0x63f0960,0x63f09c2)` uniquely
in `.text`, without masks or relocations. A controlled link of an independently
authored empty Rust main acquires the stamp when that member is selected with
`-Wl,-u,__popcountdi2`. All 209 output `.comment` bytes then equal the target.
No clang compiler is invoked by the experiment.

This resolves the build-plan's missing concrete provenance candidate. It does
not prove the historical linker input pathname, that this is the sole contributor
of an identical merged string, or clang use for RocksDB/jemalloc/other native
libraries. The clang stamp need not describe the compiler used for the node's
own C/C++ builds. The stamp alone is not a code-coverage or compiler-flags proof.

The prior [CRT packet](../RE-002-node115-crt-plt-source-link/README.md) already
identified the 98-byte body. New evidence here ties its distributed object,
producer/source DWARF and `.comment` together and demonstrates stamp inclusion
in a one-option link comparison. No new body coverage or acceptance gate is
requested. The non-unique two-byte abort match below is not attribution evidence.

## Measured offsets and comparisons

All file offsets are relative to their own ELF; VAs are unrebased target ELF VAs.

| Item | Section offset | File offset | Size / result |
|---|---:|---:|---|
| Target `.comment` | 0 | `0x64fce08` | 209 bytes; flags `0x30` (MERGE, STRINGS), not ALLOC |
| Target clang entry | `0xb8` | `0x64fcec0` | `clang version 22.1.0-rc2` |
| Object `.comment` | 0 | `0x388` | 26 bytes, including leading NUL |
| Object clang entry | 1 | `0x389` | exact same string |
| Object `.text.__popcountdi2` | 0 | `0x40` | complete 98-byte symbol, zero code relocations |
| Target popcount body | `.text+0x4fd7660` | `0x63ef960` | VA `0x63f0960`, 98/98 raw equal |
| Independently checked direct call | — | `0x63614ee` | VA `0x63624ee`: `e8 6d e4 08 00` -> `0x63f0960` |

Object SHA-256: `3627a131f1fba368da360104d95b052fad7864b746f86a6f4c8651a8f559cc72`.
Body SHA-256: `09027f7508488f9fabf097f96e8db1d2e2740cf931ae88d008e04df4a8ab2916`.
DWARF identifies producer `clang version 22.1.0-rc2`, language C11,
source `./lib/builtins/popcountdi2.c`, and compilation directory
`/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/compiler-builtins/compiler-builtins`.
The fresh link map identifies the supplying archive as
`libcompiler_builtins-27cfc16bdf3bb694.rlib`.

| Fixture, same Rust 1.95.0 toolchain and empty main | Clang stamp |
|---|---|
| Object emission only | absent; rustc stamp only |
| Default executable link | absent; rustc, LLD and GCC stamps |
| Link with `-u,__multf3` | absent |
| Link with `-u,__floatundixf` | absent; this negative probe alone does not prove symbol extraction |
| Link with `-C link-dead-code=yes` | absent |
| Link with `-u,__popcountdi2` | present; complete target `.comment` reproduced |

A staticlib emission lets the compiler expose bundled objects inside this
checkout without manually inspecting outside directories. A complete scan of
its object comments finds 35 objects with the clang stamp and 285 with the Rust
stamp. Every nonempty function symbol in those 35 objects is searched against
all target `.text` bytes. Only popcount has a unique complete raw match; the
two-byte `__compilerrt_abort_impl` pattern occurs 28,440 times. Absence of raw
matches for other objects is not proof of absence after relocation or optimization.
This scan is limited to the fixture's bundled objects, not every node dependency.

## Reproduce

From repository root on the supplied Linux x86-64 box:

```sh
p=research/work-items/RE-001-i11391-r6w11-clang-stamp-origin
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Replay uses installed rustc 1.95.0, GNU ar/readelf and pyelftools. It builds
serially (one job), writes transient outputs only to `work/w11-clang-replay/`,
checks the target digest before inspection, and compares fresh measurements to
`measurements.json`. It executes neither target nor generated ELF. No downloads,
services, reference-code copies or byte transplantation occur. The fixture and
replay code are independently authored under MIT. Bundled compiler objects keep
their upstream terms and are not redistributed in this packet.

`measurements.json` records exact commands/options, compiler revision, tool
versions, comment bytes and section offsets, every stamped object hash, symbol
search counts, raw body hash, decoded call, DWARF and normalized link-map input
identity. Map normalization removes only the installed toolchain directory;
no comparison bytes are normalized. `raw-evidence.txt` retains readelf dumps and
bounded target disassembly. The objdump nearest-export label is not a recovered
function name. To regenerate those excerpts, use `readelf -p .comment` on the
target and `work/w11-clang-replay/{baseline,popcount}`, `readelf --debug-dump=info
work/w11-clang-replay/popcount.o` (first 24 lines), and `objdump -d
--start-address=0x63f0960 --stop-address=0x63f09c2 artifacts/node/115/hl-node`.

## Validation and limits

`make doctor`, `make verify`, and `make reproduce` succeeded; verbose logs are
under `work/w11/`. Doctor reports Ghidra and Rust 1.94.1 unavailable; neither is
needed here. Replay was rerun against freshly compiled outputs. Controls reject
a one-bit function change, one-byte wrong placement, truncated body and one-bit
stamp change. `checks.json` records final outcomes and log hashes.
Coordinator owns the final full suite/catalogue. No shared registry or generated
file is edited. No integrated build, runtime equivalence, complete caller census,
full source reproduction or unique original toolchain installation is claimed.
The concrete remaining question is whether any other original link input supplied
the same stamp; merged `.comment` bytes cannot answer that without its link map.
