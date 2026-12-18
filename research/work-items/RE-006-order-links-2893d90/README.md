# RE-006 #3915 · Connecting OrderWire conversion and key dispatch

Orderbook. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 99ca2fd252 plus RE-006-twap-content-2037380. Can one unchanged
Rust build place the OrderWire wrappers and identify the field
visitors through the intervening content readers?

## Evidence

ELF virtual addresses. The five wrappers have one content reader call
at +44 and a conversion call via 0x64e4cf8 to 0x3b83d70. They compare
a 16-bit stack word with 418 immediately after conversion. The compiled
reader symbol calls the indicated visitor twice, at offsets that match
both direct calls in each target reader. incoming.txt gives caller FDE,
call site and destination from a .text E8 scan, verified by decoding
from the caller start. All readers in this table serve as witnesses.

| Wrapper | Bytes | Content reader | Key visitor | Table base | Error constructor |
|---|---:|---|---|---|---|
| 0x2893d90 | 277 | 0x205bdd0 | 0x2869600 | 0x5f85bc | 0x18bdbb0 |
| 0x3be4410 | 277 | 0x3a780c0 | 0x3bd0ff0 | 0x7b237c | 0x30461f0 |
| 0x5179d50 | 277 | 0x5709dc0 | 0x5171cc0 | 0x91c774 | 0x4891cf0 |
| 0x2893c80 | 262 | 0x20d33f0 | 0x28694e0 | 0x5f8544 | 0x2e325b0 |
| 0x3be4300 | 262 | 0x3a67640 | 0x3bd1110 | 0x7b23f4 | 0x46f3570 |
| TWAP witness | — | 0x56b0e30 | 0x5171440 | 0x91c6a4 | — |

The 277-byte and 262-byte wrappers correspond to MessagePack and
JSON error instantiations. Their 14 key slices agree with the object
including each length and relocated pointer's contents. Each order key
visitor spans 278 bytes. Each has two jump tables at offsets 0 and 40,
with ten length destinations and twenty one-letter destinations.
The second dispatch yields indices 0 through 6 for a b p s r t c.
The remaining slots branch to +242 for index 7. The 247-byte TWAP
visitor instead uses a b s r m t with miss tag 6 at +220. The unsigned
length-minus-one check sends both zero and eleven to the miss path.
The TWAP body has the same raw hash as the two MessagePack copies
in RE-006-twap-content-2037380. Only its distinct FDE is counted here.

## Reproduce

From the repository root, Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. Use fresh work/book-{a,b} and
work/wires-{a,b} or reuse the paired builds from the TWAP packet.
The locked RE-008-fam-a-order-decoders/wires sources compile offline
with ThinLTO, overflow checks and v0 symbols, without changing grouping.
Static only. No captured code or harness execution.

```sh
set -eu
p=research/work-items/RE-006-order-links-2893d90
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-006-twap-content-2037380/build.sh
python3 -B "$p/links.py" work/wires-a work/wires-b >work/order-links.log
cmp "$p/offline.log" work/order-links.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate to recreate windows.json and bodies.bin or --register
followed by make catalogue to replace eleven fp-orderbook comparisons.

## Results and limitations

All 17 selected pairs of post-ThinLTO objects agree. Eleven complete
FDEs, five distinct raw bodies, zero whole raw matches, 2,848 of 2,992
bytes equal before placement. After 37 ELF RELA fields with the target
addresses in ORDERS and the TWAP row, all 2,992 bytes agree without
masks. PC32 table addends are -4 and 36. Each field visitor contributes
30 independently placed table entries checked for instruction boundaries.
CIE and FDE agree without LSDA. The replay rejects a shorter or longer
body, each flipped byte, displaced fields and changed table entries.
The four in-lane content symbols match the original raw hashes in
RE-006-wire-content-205bdd0. Outside the lane only edges and sizes
are used. The layout depends on the target.

In this unmodified harness the converter has 447 bytes versus 417.
[Changing the decimal helper](../RE-006-order-convert-3b83d70/README.md)
places the converter with identical wrapper bodies. The error
constructors have 220 versus 218 or 230 versus 228. No helper or
additional reader credit. Indirect callers, full data and call graph
identity and whole-component identity remain open. No gate change.
Next isolate the two-byte differences in the error constructors.
