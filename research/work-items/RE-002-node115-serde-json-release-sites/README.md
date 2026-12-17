# RE-002 · Distinguishing serde_json releases in node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which public serde_json releases reproduce both the observed source positions and
the compiler sections used by the [Wave 20 JSON census](../RE-005-node115-wave20-serde-json-b-census/)?

## ELF observations

[compare.py](compare.py) follows R_X86_64_RELATIVE records from .data.rel.ro
into .rodata. It reads a zero pointer placeholder, path length, line and column
from 24-byte Rust source locations. The vendor path must contain
`/z_vendor/serde_json/src/` in its first 512 bytes, end in .rs, and contain
no embedded NUL. The [report](comparison.json) gives each descriptor address
and path address in that order. Across 372 descriptors there are 59 distinct
positions. Repeated descriptors count once in the version check.

| File | Distinct positions |
| --- | ---: |
| src/de.rs | 16 |
| src/error.rs | 10 |
| src/read.rs | 19 |
| src/ser.rs | 13 |
| src/value/ser.rs | 1 |

The [38 releases](versions.json) run from 1.0.120 through 1.0.157. Each SHA-256
comes from the [crates.io index](https://index.crates.io/se/rd/serde_json).
For each release the report lists missing or blank positions by zero-based
index in the sites array. Columns in Rust source are one-based. Reject a
release for this layout if any position falls outside the line or on whitespace.
This is a necessary compatibility check under the assumed Rust source layout.
It cannot identify a version by itself. No source text was recovered from
the ELF.

**1.0.149 through 1.0.152** all pass. The corresponding complete source
lines have identical SHA-256 values across these four archives. The next
highest count is 50 of 59 for versions 1.0.141 through 1.0.148. The census
probe at 1.0.154 has 46 of 59. In particular the reader increment at
read.rs line 570 column 9 occurs at line 597 in that probe. The earlier
[reader comparison](../RE-002-node115-serde-json-shared-link/) explains
the source correspondence. Differences outside these sites, other public
releases, vendored edits and changes to compiler options remain possible.

## Compiler test

[templates.py](templates.py) uses separate probe directories and the Wave 20
harness with the same raw_value feature. It checks that the only changed
package in each lock is serde_json, with the pinned checksum. Rust 1.95.0
builds for x86_64-unknown-linux-gnu with ThinLTO and overflow checks enabled.
No resulting executable runs.

For each original source role the check removes the trailing Rust symbol hash
and optional LLVM suffix. It then requires a whole compiler section with
the original SHA-256 and the ordered relocation offsets, kinds and addends.
This compares unlinked bytes, including the original placeholder fields.
It does not require the same relocation symbols or assign link addresses.
The [template report](templates.json) groups the 1,278 census entries
(799 serde_json and 479 serde_core) by role and SHA-256. The same 160
distinct byte sequences occur for all four candidates. There are 181
overlaps with the earlier JSON census. No registry credit is added here.

## Reproduce

Use Python 3.11+ with pyelftools and Capstone, Rust 1.95.0 and an offline
Cargo cache containing the harness dependencies and all four variants.
Place each of the 38 hash-checked public release archives under
`work/json-crates/serde_json-VERSION.crate`. The release URL format is
`https://static.crates.io/crates/serde_json/serde_json-VERSION.crate`.
Use an empty build root on the first run.

```sh
p=research/work-items/RE-002-node115-serde-json-release-sites
python3 -B "$p/compare.py" work/json-crates
CARGO_BUILD_JOBS=2 python3 -B "$p/templates.py" --build work/json-release-objects
python3 -B "$p/templates.py" work/json-release-objects
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records the target, archive scan, per-release
lock digests and compiler results. The report SHA-256 values cover all
positions and all grouped compiler templates.
