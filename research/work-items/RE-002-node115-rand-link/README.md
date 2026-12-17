# RE-002 · rand, rand_core and getrandom

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The source image](linked-code.bin) reproduces 19 complete FDEs and
3,795 bytes. Eight upgrade earlier unlinked records. Eleven add 418
bytes to the denominator. The input sections agree at 3,404 positions
before link. [Raw results](linked-comparison.json) include each source
hash, FDE, field, output hash and control. The two earlier exact core
number formatters and six rand_chacha FDEs remain separate.

| [Aligned run](linked-text.bin) | Exclusive stop | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x5bb9340 | 0x5bbba60 | 19 | 10,016 | 140 |
| 0x5bbba70 | 0x5bbbb60 | 3 | 240 | 17 |
| 0x1770fa0 | 0x17718f0 | 5 | 2,384 | 39 |

## Source and checks

* [The main probe](probe/src/main.rs) keeps the rand 0.8.5 thread RNG,
  rand_core 0.6.4 and getrandom 0.2.17 formatting. [A smaller probe](probe/src/bin/osonly.rs)
  keeps OsRng and its panic path. ThinLTO changes the two section sizes
  from 130 and 162 bytes to the required 131 and 156. Both larger-build
  mismatches survive as controls. The 131-byte Error drop at 0x5bbb9a0
  shares the old Tokio candidate's unlinked digest. The adjoining OsRng
  method references this drop directly. This supports its use in that
  context without establishing a unique original type.
* The [primitive-types location](../RE-002-node115-primitive-types-link/README.md)
  precedes the full rand, rand_chacha and rand_core source coordinates
  and vtables. The verifier checks every table byte and RELATIVE entry.
  The Once vtable identifies the two same-shape shims in emitted order.
  Vendor paths use each versioned source directory in z_vendor. The
  three Debug tables and 13 string entries in getrandom's switch table
  have independently recovered pointer targets.
* The [OpenSSL initialization word](../RE-002-node115-openssl-connector-link/README.md)
  and the [parking_lot_core table](../RE-002-node115-parking-lot-link/README.md)
  leave a four-byte .data gap and an eight-byte .bss gap respectively
  before the next global pointers. REGISTER and FORK_COUNTER fit these
  exactly. The next slot after the [parking_lot thread data](../RE-002-node115-percent-parking-link/README.md)
  supplies TLS offset 3288 in the 4480-byte PT_TLS allocation.
  All three TPOFF32 fields use this offset relative to the thread pointer.
  The pthread_atfork slot targets the signed-package helper in the
  [jemalloc evidence](../RE-002-node115-jemalloc-source-link/README.md).
  Two CPU feature slots come from the independent
  [ChaCha proof](../RE-002-node115-revm-crypto-link/README.md).
* Each individual source relocation is shifted by one. Three methods
  lacking relocations get a first-byte mutation. All 121 controls and
  51 alternate placements for credited methods fail. GNU as and Rust LLD
  regenerate all padding. No target instruction operand supplies a field.
  Neither the node nor the retention probes were executed.

## Two open FDEs

At 0x5bbba60 the 14-byte Error TypeId getter lacks a matching constant.
The [third probe](probe/src/bin/threadonly.rs) and both other builds
emit the same 16-byte value absent from .rodata. At 0x17718f0
getrandom_inner has two candidate pairs of sentinel words. The verifier
tries both pairs and eleven aligned 40-byte mutex placements between
early BSS anchors, excluding overlaps with relocated pointers. Only
0x64f06b0 and 0x64ffec8 together yield the expected 748-byte hash.
No independent witness places this private mutex. Both rows are excluded
from the output images and receive zero credit. The bounded search leaves
the full original dependency graph, build settings and ELF open.

## Reproduction

Use Rust 1.95.0, GNU as, Rust LLD and Python with pyelftools 0.33.
[Offline logs](offline.log) record two builds and both checks with
local paths shortened. Each of the four upstream archives retains its
MIT and Apache-2.0 notices, checked against the pinned archive.
Rust retains its own terms.

```sh
p=research/work-items/RE-002-node115-rand-link
base=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show 9126dc9b2fb0356e39dd964531eadc9e2a719d56:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
