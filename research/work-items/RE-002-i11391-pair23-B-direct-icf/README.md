# RE-002 #11391 · Can safe linker folding explain the four iterator copies?

Component `foundation`, build provenance. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `979e2fa219541d989738686f494d3d5c00d0d557`.
The MIT [probe](probe.rs) uses the published Rust 1.95.0 alloc library.
No target or fixture execution. No new coverage, registry entries or gates.

## Evidence

The [dispatch comparison](../RE-002-node115-i11391-b/README.md) left default,
disabled and safe identical code folding (ICF) indistinguishable. This probe
uses direct calls and varies the input object's LLVM address-significance table.
The table is absent in ordinary Rust objects here. An **empty** table instead
tells LLD that no symbol is marked address-significant.

The [raw log](offline.log) gives the full bytes, SHA-256, FDE addresses and
all seven direct call encodings. Addresses are ELF virtual addresses. End
addresses are exclusive. Subtract `0x1000` for file offsets in #115 `.text`.

| Callee FDE | E8 rel32 sites |
| --- | --- |
| `0x24cda60..0x24cdac6` | `0x2d187e3`, `0x2d190da` |
| `0x24cdbc0..0x24cdc26` | `0x2d18932`, `0x2d19229` |
| `0x4561f70..0x4561fd6` | `0x3c15671` |
| `0x5800f40..0x5800fa6` | `0x4d7327c`, `0x4d73b06` |

These are all occurrences of the 102-byte body in `.text`. The verifier reads
`.eh_frame_hdr`, checks the CIE encoding and FDE ranges for all nine caller
and callee extents, and decodes each caller from its start with Capstone.
Both callers at `0x2d18590` and `0x2d18e80` reach **two different copies**.
No `R_X86_64_RELATIVE` addend points to these four entries. This search covers
E8 calls and those relocations. Other ways of taking an address remain possible.

Each body computes two slice ranges with a 56-byte stride and writes four
pointers through the result pointer. The [staking comparison](../RE-004-node115-stake-delta/README.md)
identifies one `VecDeque::iter` call. The probe models the layout with four
distinct row types containing seven u64s. It makes no type-identity or
first-party ownership claim for the other three.

## Implementation and comparison

Four exported wrappers each return an iterator and a distinct constant.
Every wrapper has a direct `R_X86_64_PLT32` call at offset 4, with its field
at offset 5 and addend -4. The verifier follows each linked call to its
symbol and compares the entire 102-byte FDE. No masks or relocations in
any iterator body. At 16 requested units the ordinary link reproduces
4/4 copies and 408/408 raw bytes, 0 normalized-only and 0 unequal.
The four probe callers are controls, outside the comparison denominator.
One redirected target call is rejected even though four destinations
remain. All 816 single-bit mutations of the compiled body are rejected.

| Requested units, binary crate | Crate objects | Distinct prelink walk sections | Default / none / safe destinations | All |
| --- | ---: | ---: | ---: | ---: |
| 1 | 1 | 1 | 1 | 1 |
| 2 | 2 | 1 | 1 | 1 |
| 4 | 4 | 2 | 2 | 1 |
| 5 | 5 | 3 | 3 | 1 |
| 6, 8, 16, 32, 64, 256 | 6 | 4 | 4 | 1 |

In these binary-crate object builds, rustc already coalesces the smaller
partitions before LLD sees them. At 6 through 256 tested units all default
links have the same SHA-256. Each of three separate changes at 16 units
also leaves the default link byte-identical. They are optimization level 2,
overflow checks off, and `-Cllvm-args=--addrsig`. No claim about simultaneous
changes. A library-crate control at **one** unit produces four separate
copies in one object. The binary crate emits saved ThinLTO post-pass bitcode
for the crate objects. The library-only control lacks this pass.

At 16 requested units, each walk section sits in a separate object. Take
the four original objects or their separately compiled counterparts with
empty `.llvm_addrsig` tables in every combination. Other objects are fixed.
For each of the 16 subset links the verifier checks every pair of call
destinations. Each bit in the log selects one marked input, low bit for
`walka` through high bit for `walkd`.

| Objects with empty tables | Subsets | Destinations under `--icf=safe` |
| ---: | ---: | ---: |
| 0 | 1 | 4 |
| 1 | 4 | 4 |
| 2 | 6 | 3 |
| 3 | 4 | 2 |
| 4 | 1 | 1 |

Two calls share a destination exactly when both corresponding objects have
empty tables. The tables disappear in every final PIE. **Default, none and
safe remain viable with ordinary Rust objects.** These four copies disfavor
unrestricted all-mode folding and safe folding with two or more such eligible
inputs. The original input sections, exclusions and address significance are
unknown. This probe cannot establish a node-wide unit count or a package's
optimization or overflow settings. The [Location census](../RE-002-i11391-location-copy-census/README.md)
uses a different invariant about repeated data records.

## Reproduce

From the repository root on arm64 macOS, Python 3.12.14, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 `59807616e` with the Linux x86-64 standard
library and bundled rust-lld 22.1.2. The host linker stamp differs from the
Linux distribution's repository string. The exact compiler and linker
arguments are in [replay.py](replay.py). The Rust probe uses only the
sysroot, so it has no Cargo dependencies or lockfile.

```sh
set -eu
p=research/work-items/RE-002-i11391-pair23-B-direct-icf
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
d=$(mktemp -d "$PWD/work/direct-icf.XXXXXXXX")
TMPDIR="$d" python3 -B "$p/replay.py" > "$d/first.log"
TMPDIR="$d" python3 -B "$p/replay.py" > "$d/second.log"
diff -u "$d/first.log" "$d/second.log"
diff -u "$p/offline.log" "$d/first.log"
```

Both independent runs completed 14 compiles and 72 PIE links apiece and
produced log SHA-256 `acdbcf4c036ee8e4317781d7769b65644bec3b95ee30895567a87b5ac2032d40`.
The last diff is host-specific. The replay manually links all emitted
`*.rcgu.o` files from `--emit=obj` with `--gc-sections` and four retained
roots. It tests Rust object code and linker behavior only. A preliminary
regular binary-crate link could not locate Linux gcc_s, util, rt, pthread,
m, dl and c on this host. No integrated link or startup equivalence follows.
Next compare the rebuilt Linux node's actual input sections, folding map
and startup registrations against the pinned target.
