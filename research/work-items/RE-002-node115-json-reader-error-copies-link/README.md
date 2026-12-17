# RE-002 · JSON error constructors and cleanup copies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [reader probe](../RE-002-node115-json-read-positions-link/probe/)
supplies two compiler forms. Each is present nine more times. Four
of their local ErrorCode cleanups match a compact rust-core specialization
from [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/).
The [windows](windows.json) list all 22 new intervals. Equivalent
monomorphizations and the exact original crate revisions remain open.

| peek_error, 102 B | error, 71 B | ErrorCode cleanup | Measured cleanup bytes |
| --- | --- | --- | ---: |
| 0x1575390 | 0x15766c0 | 0x158af70 | 44 |
| 0x16ffc80 | 0x17009c0 | 0x1704680 | 44 |
| 0x1775ee0 | 0x1776c20 | 0x1776cc0 | 0 |
| 0x1d75420, 0x1d75490 | 0x1d77ad0, 0x1d77b20 | 0x1daeb80 | 0 |
| 0x2f1a8d0 | 0x2f1b1c0 | 0x2f1b210 | 0 |
| 0x3ef1a90 | 0x3ef3450 | 0x3f3c090 | 44 |
| 0x47799d0 | 0x477a710 | 0x477a8b0 | 44 |
| 0x5259050 | 0x525a6a0 | 0x525c020 | 0 |

## Placement evidence

Exclude every measured interval when resolving references. Find the
previously linked reader pair and position_of_index by their unique full
FDEs in the [prior comparison](../RE-002-node115-json-read-positions-link/).
Check the peer constructors against the compiler objects, decode their
disjoint references and require the common position, syntax and cleanup
targets. Check that 0x64c24e0 names serde_json/src/read.rs at 580:59.
The earlier [CGU analysis](../RE-015-i3909-cgu-reloc-placements/) also
identified the pair starting at 0x1775ee0 as residual anchors.

Use the [external bindings](../RE-002-node115-thinlto-external-slots-link/)
to link the 242-byte ErrorCode and 206-byte I/O destructor witnesses
over all disjoint FDEs of the right size. There are six and 77 matches,
respectively. Combine the six with the four compact cleanup starts.
Each constructor has exactly one such cleanup within 384 KiB. Select
the nearest preceding 206-byte match within 16 KiB of each compact
cleanup. At 0x477a8b0 the nearer of two candidates succeeds and the
other fails. These locality rules depend on the observed layout.
No external witness receives credit.

## Checks

Before placement 1,302 of 1,733 bytes agree. Resolve 58 PLT32, 49
GOTPCREL and nine PC32 fields and compare all **1,733 bytes** with no
masks. The [report](linked-comparison.json) records all 22 linked
CIE and FDE comparisons and 540 bytes of exception tables. One-byte
start shifts and per-byte input bit flips fail. Moving each binding
eight bytes gives 119 differences in 116 tests. All 1,075 alternate
bindings fail with 3,736 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0 with cached locks.

```sh
set -e
p=research/work-items/RE-002-node115-json-reader-error-copies-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --reader "$d/release/deps" \
  --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) preserves comparison hashes from separate
builds. The default offline cache lacked memchr 2.8.2. The clean replay
used a cache populated from both locks with checksums verified. Changing
the cache directory changed private LLVM promotion suffixes. The verifier
omits the trailing `.llvm.<digits>` in symbol labels only. It checks the
Rust hash and all code and relocation bytes. All analysis is static.
Other library methods, data layout and
whole-ELF equivalence remain open.
