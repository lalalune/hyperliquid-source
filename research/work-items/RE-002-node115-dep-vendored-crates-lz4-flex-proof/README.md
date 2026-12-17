# RE-002 #3929 | lz4_flex location evidence for Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [inventory](../RE-002-node115-vendor-inventory/inventory.json) reports three
files and [build provenance](../RE-002-build-provenance/provenance-115.json)
leaves the version null. Both agree with the ELF. The [overflow census](../RE-002-node115-vendor-overflow-census/)
used 0.14.0 for four matches. The [wave 19 lock](../RE-002-node115-unmined-crates-wave19-census/harness/Cargo.lock)
pins another plausible source, 0.11.6. This experiment separates those two
MIT crate archives with their recorded checksums. Their packaged VCS IDs are
6460047c0ba18bf4e3331894c8db220bc724a439 and
1bffdcbbf906a234b913937cb2f57c0245915038 for 0.11.6 and 0.14.0 respectively.

## Observations

| FDE start | bytes | fixed bytes matching both | location edges matching 0.11.6 | matching 0.14.0 |
|---|---:|---:|---:|---:|
| 477e5c0 sink | 276 | 236 | 4 | 0 |
| 477e950 small | 1766 | 1542 | 25 | 0 |
| 477f040 large | 1798 | 1574 | 25 | 0 |
| 477f750 last literals | 362 | 326 | 4 | 0 |

For each object the verifier excludes only 131 four-byte ELF relocation fields
from the 4,202-byte comparison. It then follows the target displacements.
The log gives hexadecimal field offset > target VA followed by the source
object's filename, decimal line and column. For example, small +0x6b2 resolves
to 0x6497150, compress.rs line 629 column 15 in #115 and 0.11.6.
0.14.0 emits 606 column 15. The comparison strips the build directory through
the crate root and checks the remaining path. Repeated edges count separately.
The other fields give nine direct helper edges (including 0x477e7c0),
five matching literal payloads and 59 GOT references to seven slots. The
ELF identifies memcpy dynamically. The six Rust roles are inferred from
object symbols and consistent slot use. Their implementations and the
count_same_bytes body remain outside this comparison.

Across the ELF, 51 symbol-zero RELATIVE records yield 47 distinct path,
line and column triples. The compiled 0.11.6 objects contain all 47,
0.14.0 only two. This measures inclusion, not equality of entire data sets.
The size-prefixed probe alone with the encoder gave 46/47 for 0.11.6.
Adding decompress_into emitted the missing decompress_safe.rs 196,31
(expected output length addition). In the node, 0x47802e3 loads that location
and branches through 0x478025c and 0x478026f to the same inferred addition
overflow slot as the drivers. This does not identify the exact decoder API.

Both caller FDEs at 0x2b7a290 and 0x5ab5be0 compare against 65535 and
branch unsigned above-or-equal to the 16384 arm. The fallthrough loads 8192.
Four calls bind through RELATIVE slots 0x64e77a0 and 0x64e77a8. The checks
read pcrel sdata4 ranges from the indexed .eh_frame records, decode each
selected range, validate internal immediate jump boundaries and inspect
the selected branch and call sites. No exhaustive reachability claim.

## Interpretation and limits

Prefer 0.11.6 as a compatible source candidate for these four existing
vendored-crates windows. The 0.14.0 fixed-byte result survives, but its
location data conflicts throughout. Other releases or local edits could
preserve those coordinates. The private lockfile, fork status, feature
selection, exact profile and full link remain unknown. No additional
registered bytes, first-party credit or gate change requested.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12, pyelftools, Capstone 5.0.7, GNU ar,
rustc +1.95.0. Run from repository root. Populate the cache once from pinned
public inputs if absent. The verifier checks both digests before extraction.

```sh
mkdir -p work/lzproof
for v in 0.11.6 0.14.0; do
  curl -fsSL "https://static.crates.io/crates/lz4_flex/lz4_flex-$v.crate" -o "work/lzproof/$v.crate"
done
p=research/work-items/RE-002-node115-dep-vendored-crates-lz4-flex-proof
python3 "$p/verify.py" > work/lzproof/replay.log
cmp "$p/offline.log" work/lzproof/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: probe.rs instantiates public APIs. Sequential rlib builds
use edition 2021, opt-level 3, overflow checks, 16 codegen units, std,
safe encode/decode and checked decode, plus alloc for 0.14.0. Frame is off.
An exploratory single-object build gave 1788/1836-byte drivers and a
thin-LTO executable trial for 0.11.6 gave 1407/1475. Neither was used for
the census-profile comparison. No target or probe executable ran.

Runtime logs: [offline.log](offline.log) includes both comparisons and
rejections of an altered indirect call displacement and a one-bit change
to line 629 in copied location bytes.
