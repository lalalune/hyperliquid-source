# RE-001 · #11363 / #3929 · decimal scaling thresholds (worker 27)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: dependency numeric data / foundation. All addresses below are ELF
virtual addresses; measurements also record file offsets.

## Bounded result

The 96-byte array at `0x94480c..0x94486c` has eight little-endian
three-u32 entries. Entry n−1 is exactly `floor((2^96−1)/10^n)`, n=1..8.
This is the largest unsigned 96-bit coefficient that can be multiplied by
10^n without exceeding 96 bits. For every entry, q−1 and q fit, while q+1
fails the mathematical bound. These are static integer checks, not target
execution or vulnerability analysis.

Two RIP-relative references at `0x5c45095` and `0x5c4511b` select that array
in the previously matched `rust_decimal::ops::common::Buf12::find_scale`
body `0x5c45050..0x5c4517b`. The index arithmetic multiplies by three then
uses scale four: 12 bytes per entry. Comparisons read the high u32 at +8
and, when required, the low u64 at +0. The separately handled exponent 9
uses immediate values; it is **not** a ninth array entry. The raw disassembly
is retained in `find-scale.objdump.txt` (trailing whitespace removed).

| Data | Intervals (start; exclusive end in measurements) | Bytes |
| --- | --- | ---: |
| 10^0..10^9 as u32 | 0x9447a4, 0x9447e4, 0x94486c, 0x9449cc, 0x9449f4 | 5 × 40 |
| Maximum 96-bit scaling coefficients for 10^1..10^8 | 0x94480c | 96 |
| 10^1..10^19 as u64 | 0x944898 | 152 |

All seven intervals are non-UTF8 `.rodata`; 448/448 target bytes match
288 unique compiler-emitted data bytes, without masks, relocations or
patched bytes. `constants.rs` independently generates the arrays using
integer arithmetic at compile time. It contains no copied target byte
literals or copied upstream table entries. New code is MIT.

## Prior evidence and limits

Inspection against fetched origin/main found these arrays already compared
by [the decimal arithmetic packet](../RE-002-node115-rust-decimal-arithmetic-link/README.md).
They are therefore **not newly discovered unowned bytes**. This packet resolves
the opaque threshold array's arithmetic meaning, records its limb layout and
caller ownership, and supplies a small authored compiler comparison independent
of the earlier crate build. New coverage credit is zero. It does not claim to
finish the broader unowned numeric-formatting data inventory in #11363.

Replay verifies the complete linked bytes and hashes of eight existing caller
windows before using their symbol attribution. Their ranges and names come
from that prior comparison; this is not a new FDE census or independent source
rebuild of those callers. The focused Capstone scan records direct references
within those eight windows only, not every incoming reference in the ELF.
The arrays support decimal arithmetic adjacent to numeric formatting; this
packet does not relabel those callers as formatting functions.

Boundary inequalities establish the table formula. They do not establish all
rounding, scale-selection or error behavior of find_scale. No original crate
graph, original symbol identity, whole-library identity, section-order match,
whole-ELF equivalence or acceptance-gate change is claimed. Neighboring strings,
padding and jump tables remain outside the 448-byte denominator. Next work:
continue the unowned-data census outside these already compared intervals.

## Replay and checks

From repository root, with provisioned Rust 1.95.0, Python, pyelftools and
Capstone, run:

```sh
python3 research/work-items/RE-001-i11363-w27-decimal-scale-thresholds/replay.py
(cd research/work-items/RE-001-i11363-w27-decimal-scale-thresholds && sha256sum -c MANIFEST.sha256)
```

No download, Cargo build, target execution or probe execution occurs. The replay
builds only an object, twice, using one codegen unit; temporary output stays
inside this packet and is removed. `--record` explicitly refreshes the measured
JSON and the compiler-only data artifact. The default mode checks retained
measurements without rewriting them. No original bytes enter compilation.

`measurements.json` records exact compiler options and versions, source/object
hashes, raw compared data, addresses, observed xrefs, caller hashes, mathematical
boundary controls and two-build equality. It verifies no loader relocation
starts within a compared interval, no object relocation applies to any emitted
array, each ±1-byte shifted target window fails, truncation fails, and flipping
the low bit of every compared byte fails (448 trials).
`compiler-data.bin` concatenates compiler symbols SMALL_POWERS, SCALE_LIMITS,
LARGE_POWERS; it is not captured or transplanted target data.

`provenance.json` records checkout and fetched main revisions and proves the
relevant prior evidence, licensed vendor references and artifact provenance
are unchanged between them. It records GNU objdump's version and the exact
bounded disassembly command is:

```sh
objdump -d --start-address=0x5c45050 --stop-address=0x5c4517b artifacts/node/115/hl-node
```

`make doctor`, `make verify` and `make reproduce` passed; verbose logs remain
under ignored `work/w27-*.log`, with hashes and tails retained in provenance.
Ghidra is unavailable, and was not required for this static comparison.
Full suite and catalogue checks remain coordinator-owned as assigned.
