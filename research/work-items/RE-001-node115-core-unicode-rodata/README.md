# RE-001 #3929 · Rust power and Unicode tables and panic literals

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, rust-core dependency. Do the pinned compiler's
power table, Unicode lookup objects and panic messages agree with the destinations
of registered Rust routines? Static only. VAs in .rodata equal file
offsets in this target.

## Evidence

Use Linux x86-64 rustc 1.95.0 (59807616e), its distributed
libcore-120cbae4e86ec454.rlib with SHA-256
`ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2`,
Python 3.12.3 and Capstone 5.0.7. The matching data comes directly
from the relocatable object in that archive. [Rust terms](MIT.txt)
and [Unicode terms](Unicode-3.0.txt) follow the distribution's
COPYRIGHT-library.html, including the Unicode data exception.

The [replay](replay.py) uses the existing data-object packet's ELF and
archive readers. It pairs compute_float, Unicode and panic_const symbols spanning
their entire text section with rust-core FDEs whose starts are 0x167c730 or fall in
0x1681aa0..0x1681e80 or 0x16827c0..0x1682df0, inclusive. Check equal
extent and all code positions outside actual four-byte RELA fields
(types 2, 4, 9, 41, 42). For each local PC32 LEA use field VA plus
signed displacement minus symbol offset minus addend to obtain the
data section start. Require a complete relocation-free .rodata input
section at that address and compare all its bytes without masks.
[Compiled data](compiled.bin) follows ascending target addresses.
[Records](records.json) give the function symbols, unlinked code
hashes, xref bytes, fields, sections and rejected alternatives.

- The f64 compute_float consumer has a GOTPCREL relocation at
  0x167c778. The MOV at 0x167c775, `488b0d1c57e604`, resolves
  to 0x64e1e98. The RELATIVE addend there points to 0x46f8d0.
  All 10,416 bytes of POWER_OF_FIVE_128 match, covering 651
  16-byte entries. Only the read-only table is registered.
  An independent integer check reproduces every pair of little-endian
  u64s (high word first). For k from -342 to 308 let p = 5^abs(k)
  and b = bit_length(p). For nonnegative k take the integer part
  of p times 2^(128-b). For negative k take 2^(127+b) divided by p,
  rounded up for b at most 64 and down otherwise. Always rounding down
  misses exactly 27 entries, from -27 through -1. This characterizes
  the observed constants without claiming the original generator.
- Five Unicode offset arrays start at 0x46d7bc, 0x46ddab, 0x46e142,
  0x46e441 and 0x46e564. The same five lookup functions use short
  runs at 0x472180, 0x478554, 0x4785e4, 0x478668 and 0x478714.
  Six more inputs from 0x46ece7 through 0x46f29b exclusive feed
  is_printable at 0x1681aa0.
- At 0x16828f7, `488d0d4ef9defe` selects 0x47224c. Its 1,462
  ordered lowercase pairs contain one expansion, U+0130 mapping to
  0x400000. The instructions at 0x16829aa and 0x16829b2 supply the
  two output scalars U+0069 and U+0307. At 0x1682a07,
  `488d0dee25dffe` selects 0x474ffc. Its 1,554 ordered uppercase
  pairs use all 102 expansion indices. The code at 0x1682aba masks
  with 0x3fffff and multiplies by three. The LEA at 0x1682ac4
  selects the 1,224-byte array at 0x47808c. Its first triple
  (83, 83, 0) is selected by U+00DF.
- Ten panic strings distinguish same-shaped code. For example the
  LEA in 0x1681de0 selects 0x46eb1a, the 31-byte negation-overflow
  message. The equal-length division-overflow candidate fails there.
  The [negative rows](records.json) retain all 13 such failures.

## Reproduce

Use the repository root. Registration used the same replay with
--register followed by make catalogue. No captured program runs.

```sh
core=research/work-items/RE-001-node115-core-unicode-rodata
python3 -B "$core/replay.py" >work/core-unicode.log
cmp "$core/offline.log" work/core-unicode.log
(cd "$core" && sha256sum -c MANIFEST.sha256)
objdump -dw --start-address=0x16828c0 --stop-address=0x1682af0 artifacts/node/115/hl-node
make catalogue-check
```

## Limits

[Offline comparison](offline.log) covers 30 disjoint objects and 42,124
raw-equal bytes. First, middle and final bit mutations and one-byte
shifts in both directions fail for every object. This uses the published
rlib as a pinned compiled source. There is no fresh compiler bootstrap,
historical linker reconstruction, full Unicode implementation claim,
panic Location record comparison or gate change. Next trace the
DecimalSeq left_shift data through the consuming code.
