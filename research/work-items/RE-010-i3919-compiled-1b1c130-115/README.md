# RE-010 #3919 · BolePool MessagePack counter calls

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. Only this directory
changes. Exchange identity stays false.

## Evidence

Can the direct map call predict the missing Rust sequence relocation
for field 16? Each complete parent has exactly one call to each of
the two destinations below. The jump table at the RIP reference
+0x2f9 leads through slot 16 to +0x461 and the duplicate edge names
`uobc`. Slots 15 and 17 fail this selection.

| BolePool VA | +0x2bc3 sequence helper | +0x47c direct counter reader |
|---|---|---|
| 0x1b1c130 | 0x18bc160 | 0x19e4e10 |
| 0x3309630 | 0x3041f30 | 0x30db2f0 |
| 0x495bae0 | 0x4890c90 | 0x48abba0 |

The input is the archived rustc 1.95.0
`SeqAccess::next_element::<alt_state_decode::exch::BucketCounter>`
from research/work-items/RE-008-alt-exchange-book-rmp/{census.json,bodies.bin},
offset 39668, length 141, type in harness/l/src/exch.rs. The existing
dep-vendored-crates-06.json windows retain the unplaced body. The
Locus elements packet resolves BucketLimits separately. No full ThinLTO
build was attempted under the private scratch and build limits.

Use the map destination S before reading the helper target bytes. Encode
S − 4 − (helper + 31) as signed little-endian PLT32 in the sole RELA
field. All three full FDEs match without masks after placement. Each
improves from 138 to 141 equal bytes, with 137/137 outside the operand
already equal. This resolves three call operands using one distinct
source body. Both sibling destinations and S+1 fail for each copy.
Flipping bit zero at each target byte fails all 423 comparisons.
The six parent calls supply observed addresses, so this tests their
relationship and does not predict linker layout.

## Packing evidence

The sequence helper on exhaustion writes success tag 9 and clears only
the date at result +16 in the payload. On nested success it transfers
all 24 bytes from +8, including the last word. The caller consumes
that word at rsp+0x94 even when selecting the default. Both final
gathers store 8/4/8/4 bytes at rsp+0x528, +0x530, +0x534, +0x53c
(counter +0xf8 relative to the pool at +0x430).

An explicit empty counter differs from exhaustion. With a fresh marker,
sufficient depth and zero container length, the nested reader takes
+0x11d to +0x973 for fixmap 0x80 or +0x7a5 to +0xae1 for fixarray
0x90. Both yield count zero, date 0xf6401a and zero time. In the map
path the store at +0x993 ends at rsp+0x8b inclusive. The load at
+0x99b takes rsp+0x88..0x8f through +0xd0 and +0xf0, so its upper
word comes from the stack. In the array path movd zeroes the upper
lanes of xmm1. punpckldq then pshufd 0xe1 yield date, seconds,
fraction and a known zero. Both return through +0x10c0. Thus treating
all 24 bytes as a canonical default would overconstrain the comparison.
Field names and padding are layout interpretations. No value is assumed
for untouched bytes. The logs retain selected instructions for manual
path review. No complete wire execution or error-path equivalence.

## Replay

From the repository root with Python 3.12.14, Capstone 5.0.7 and
pyelftools 0.33, offline. The verifier checks the ELF digest, FDE
starts and lengths and archived source hashes. No executable runs
from the capture or the Rust build.

```sh
set -eu
p=research/work-items/RE-010-i3919-compiled-1b1c130-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" --baseline | cmp - "$p/baseline.log"
python3 -B "$p/check.py" | cmp - "$p/offline.log"
```

The baseline includes the prior RE-005 report of 16,698 vs 16,670
bytes. The +0x2116 branch/select gap remains 28 bytes in length.
No parent comparison credit, new registry bytes, full dependency
closure, data/vtable placement or whole-ELF claim.
