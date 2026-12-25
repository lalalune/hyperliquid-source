# RE-007 #3920 · HIP-3 approval membership, callers and helpers

The [registered switch](../RE-007-i3916-dex-user-switch/README.md) at
[0x448cd50, 0x448d086) already has a `dex-registry` window. At
`6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0` this is the only overlapping
window across all 132,856 node records. This supplement adds **zero
windows**. It checks whether the same method still agrees with the caller
layout, follows its compiler-generated edges to actual helper bodies and
tests the state changes at saturation.

Every address is an ELF VA in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node is only read statically. New Rust and Python are MIT.

## Replay

Run these commands at the repository root. The saved replay uses the
[existing unplaced object section](../RE-007-i3916-dex-user-switch/body.bin),
the registered comparison, [census.json](census.json) and the captured ELF.

```sh
set -eu
p=research/work-items/RE-007-i3920-star-membership
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

The complete check recompiles the source, compares the objects and final
link, and runs only the independently compiled Rust candidate and control.
The recorded build used Linux x86-64, Rust 1.95.0 (59807616e, LLVM 22.1.2),
Cargo 1.95.0, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GCC 13.3.0
and GNU ar 2.42. The vendored dependencies and lockfile work offline.

```sh
set -eu
p=research/work-items/RE-007-i3920-star-membership
mkdir -p work
d=$(mktemp -d work/star-membership.XXXXXX)
for attempt in first repeat; do
    python3 -B "$p/build.py" "$d/$attempt"
    python3 -B "$p/replay.py" --build "$d/$attempt" > "$d/$attempt.log"
    cmp "$p/offline.log" "$d/$attempt.log"
done
```

Both clean builds on Boat agreed on the [comparison](census.json) and the
[offline log](offline.log) byte for byte.
Use `--write DIR` with `--build` to export an independent comparison.

## Caller and state evidence

Three 4,040-byte FDEs have the same sequence of three method calls.

| Caller FDE start | First flag | Second flag | Membership |
| --- | --- | --- | --- |
| 0x2c4d2f0 | 0x2c4d822 | 0x2c4d853 | 0x2c4d884 |
| 0x55b8420 | 0x55b8952 | 0x55b8983 | 0x55b89b4 |
| 0x55b93f0 | 0x55b9922 | 0x55b9953 | 0x55b9984 |

All nine sites use the [same mutable lookup](../RE-007-i3920-dex-registry-upper-indexers/README.md)
through slot 0x64e6ad8. Its code at 0x446b3fb multiplies the index by
0x510 before adding the table base. The callers supply the returned row,
a key address at stack +0x130, a byte from +0x158 and a result buffer at
+0x10. The [two flag setters](../RE-001-i3920-dexreg-user-flags/README.md)
use slots 0x64e7c88 and 0x64e7c90. Membership uses 0x64e7c98. The shared
exit checks tag 0x1a2 and emits 14 on success. Each error path copies
seven aligned 16-byte lanes and emits 15.

[build.py](build.py) builds the existing [Rust method](../../../src/node115-dex-registry-user-switch/src/main.rs)
in a temporary crate. The original compact projection ends immediately
after the map at +0x428. Extending the opaque tail to +0x510 and allowing
a 112-byte, 16-byte aligned error envelope leaves the compiler's entire
822-byte method unchanged. The extra payload models width and alignment
only. The code of `set_user` is unchanged in the candidate. The 80-byte
unwind record has the same range and CFI as #115, with the CIE and PC
checked separately. There is no LSDA for this method.

[oracle.rs](oracle.rs) compares the result and every ordered key and flag
against a linear model. The 304 cases include a Main row, a missing table,
wrapped deque and tree searches, compact table limits, 9,999, 10,000 and
10,001 keys, and repeated enable and disable operations. An enable on a
missing key at 10,000 returns the owned message `too many users`. An
existing key with an empty option can be re-enabled at that limit. Its
flags start false. Existing nonempty flags survive enable. Disable clears
the option while retaining the key and its contribution to the count.
The two flags' application names remain inferences.

The [actual run](offline.log) reports six unavailable, six full and 292
successful cases with zero disagreements. Changing the threshold test
from `>= 10_000` to `> 10_000` changes only fixed byte +642. It fails
three cases on the 10,000-key boundary. Independent controls flip one bit
at each of 790 fixed bytes and omit or redirect each of the eight RELAs.
Placement at the observed destinations produces all 822 bytes.

## Helper and unwind results

| ELF start | Object or method | Raw equal | Equal outside compiler fields |
| --- | --- | --- | --- |
| 0x448cd50 | Membership | 792/822 | 790/790 |
| 0x455ada0 | Ring search | 557/577 | 557/557 |
| 0x3cd1190 | Hybrid map entry | 1085/1119 | 1083/1083 |
| 0x6355830 | Prefixed malloc | 176/194 | 173/173 |
| 0x141e264 | Raw vector allocation error | 13/21 | 13/13 |
| 0x141e251 | Allocation failure | 15/19 | 15/15 |
| 0x141e280 | Capacity overflow | 17/29 | 17/17 |
| 0x3f16e60 | Default insertion in a separate one-unit object | 244/263 | 243/243 |

The two search closure names in the switch and the search from map entry
resolve to a single 577-byte body in the new link. The linked build
uses 16 codegen units, ThinLTO, overflow checks and the vendored prefixed
allocator with stats and profiling. A preliminary build without those two
features emitted a 178-byte malloc. The matching build verifies the
[native object](../RE-002-node115-jemalloc-source-link/linked-comparison.json),
its actual archive member and the GOT and TLS relaxations. Rust fields are
only four-byte PC32, PLT32 or GOTPCREL. The comparator checks the GLOB_DAT
import for `memcmp` and both PLT resume transfers in the entry cleanup.
The entry FDE has 84 bytes and its complete 36-byte LSDA agrees. CFI and
LSDA mutation checks cover 260 and 36 bytes respectively.

**The linked default insertion remains longer** at 285 bytes. Its negative
result is retained. The separate [layout.rs](layout.rs) probe uses the
same compiled base crate and the two-Boolean option, following the earlier
[foundation comparison](../RE-001-node115-foundation-map-layouts/README.md).
It reproduces the 263-byte target and the 56-byte FDE. The bounds message
agrees. The attached location is `base/src/l1_map.rs` line 172 column 63
in the probe and `base/src/l1_map/entry.rs` line 64 column 17 in #115.
The diagnostic metadata differs. This evidence does not establish a
single matching link for all helpers, recursive callee identity, full
caller bodies, the original source spelling, live behavior or a component
acceptance gate.
