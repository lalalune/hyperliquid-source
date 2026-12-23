# RE-012 #3921 · Spot trailing orders in info-api

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 39a06f6b8a, replayed over e544bfea8c. One relocation-qualified FDE.
All addresses are ELF VAs with exclusive ends. No gate request.

## Observations

The 1,890 bytes at 0x23e02c0..0x23e0a22 decode to 387 instructions.
FDE 0x1107de0 points at CIE 0x103d604 and LSDA 0x218a3c.
A scan of every E8 position in .text finds five calls, each on a
decoded instruction boundary in the indicated caller.

| Caller | Call |
|---|---|
| 0x2362850 | 0x236290b, 0x2362c1a |
| 0x23d0600 | 0x23d1588 |
| 0x23dc4e0 | 0x23dcbe4 |
| 0x2427470 | 0x2427795 |

The [market collector](../RE-012-info-order-markets-115/) and L4
caller share this conversion. At 0x23e02dd the full first qword
selects tag 2, advancing eight bytes before calling
[0x23de360](../RE-012-info-order-slab-115/) at 0x23e02f0. Otherwise
the low dword at 0x23e032f selects tag 1 for the size at +8.
A zero size skips the first scale lookup. The two 2,048-byte
tables at 0x60d448 and 0x5ed748 agree in contents. The first
scales size and the second scales limit and threshold prices.
The key multiply at 0x23e0412 branches on overflow to 0x23e0967,
which sets RAX to all ones and jumps back to 0x23e041d.

0x23e0568 calls [the condition formatter](../RE-001-node115-residual-trailing-descriptions/)
at 0x2d39ad0. The numeric threshold separately tests best at +0xd0,
mode byte +0xb8 and direction byte +0xb2. No best gives zero.
In absolute mode subtraction must be strictly positive at 0x23e05b0.
Addition must clear carry at 0x23e05cb. In percentage mode the factors
use signed divisors -100000 and +100000, round through 0x64e1890,
then apply the one-tick minimum at 0x23e0772..0x23e077a.
0x23e08bd writes the scaled result at row +0x80. The position byte
at +0x92 is zero and the TIF byte at +0xa5 is five. Names follow
the MIT RE-006 projections and are inferences. Only canonical
direction and absolute flag bytes are modeled.

## Compiled result

[census.py](census.py) checks the unmodified compiler section in
[bodies.bin](bodies.bin) against the complete FDE. With token lookup
in a separate metadata rlib, ThinLTO reproduces 1,661 of 1,890 bytes
raw. All 1,658 bytes outside the 58 four-byte RELA fields agree.
Applying S + A − P to those fields reproduces every byte. No branch,
opcode or block normalization is used. The decoded RIP-relative
operands and direct calls agree with the field map. Only this VA
matches outside the fields among all 19 equal-length FDEs.
[census.json](census.json) records the full offsets, symbol roles,
data hashes, GOT destinations and linked frames. CIE, 84-byte FDE
and 80-byte LSDA agree. Each low-bit change outside the fields
and each one-byte destination shift breaks placement.

The same source is built three times. The consumer uses LLVM
`-likely-branch-weight=2000`. The same weight for the metadata
rlib retains the two reordered blocks described below. Both 1024
and 1200 for the metadata rlib reproduce the target with identical
function bytes and references. This isolates code placement sensitivity
to the compiler's likelihood estimates. Neither those flags nor the
crate boundary are inferred to be original. Only one window is counted.
The normal renderer and description formatter already have separate
comparisons. The perpetual sibling at 0x23ddd90 is also registered
independently and earns no credit here.

## Negative controls

[build.sh](build.sh) compiles the unchanged MIT
[trailing-price projection](../RE-006-i3915-trailing-price/) as a
1,889-byte control. The second build borrows the
[trigger row](../RE-006-i3915-trigger-row/) key formatter, splits
the scale tables, loads the divisor during row construction, copies
the client ID before the kind call and delays division until after it.
This single-crate control reproduces the full extent. [comparison.json](comparison.json)
retains the control, unplaced section, target, relocated candidate,
bindings and remaining offsets. There are 1,643 raw-equal bytes and
1,864 equal after applying all 58 compiler PC32, PLT32 and GOTPCREL
fields using S + A − P. No byte masks. The CIE and 84-byte FDE
match after reference placement and all 80 LSDA bytes match directly.

The 26 unequal bytes include both incoming branch displacements.
The compiler places saturation at +0x69a and the diverging token
unwrap at +0x6a6. The node places unwrap at +0x69a and saturation
at +0x6a7. [verify.py](verify.py) checks the two branch targets,
the return edge to +0x15d, immediate, panic Location and GOT call
under that block correspondence. Every other instruction compares
directly. This diagnostic assumes unwrap cannot return. It rejects
truncation, each of 1,890 low-bit changes and each of 58 one-byte
destination shifts. It does not qualify the body for byte credit.

The normal and description wrappers are six-byte unlinked delegates.
Their targets have separate packets. The cleanup call binds to
0x24391c0. Local helper bytes, target hashes and slots are recorded
without helper credit. Probe panic source paths and coordinates
differ from the checked spot_meta.rs Locations. No direct vtable
operand was identified. Helper internals, indirect callers, external
linkage, arbitrary invalid tags and whole-component identity stay open.
Next check the enclosing L4 caller at 0x23dc4e0 and the
0x22ef790 side collector together.

## Reproduce

At repository root with fresh output directories. [offline.log](offline.log)
records tool versions, object hashes and test outcomes. Both fresh runs use
Rust 1.95.0, edition 2024, O3, checked overflow, PIC, ThinLTO and four
consumer codegen units. The PIC metadata rlib uses one unit and
embedded bitcode. Each log lists base, late, 2000, 1024 and 1200 in
that order. Only independent layout and arithmetic tests run.

```sh
set -eu
p=research/work-items/RE-012-info-spot-trailing-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i95/I work/i95/J; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d"
done
for o in work/i95/I/{base,late,2000,1024,1200}/*.o; do
    cmp "$o" "work/i95/J/${o#work/i95/I/}"
done
```
