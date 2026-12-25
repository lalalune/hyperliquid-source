# RE-007 #3916 · Notional share collector at 0x3db8470

Component `risk`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The source in
this packet is identified by [MANIFEST.sha256](MANIFEST.sha256). Static
comparison only. No captured executable ran. No gate change.

## Evidence

The [risk inventory](../RE-007-node115-risk-mapped-inventory/inventory.tsv)
listed the 1,299-byte collector as uncompared. The
[previous flat model](../RE-007-node115-notional-collector/README.md)
identified two iteration phases and the
[share probe](../RE-007-node115-risk-ntl-share/README.md) matched the first
row helper. [collector.rs](collector.rs) now produces the entire FDE,
including actual tree traversal, both share paths, vector growth and cleanup.
The compiler symbol is an alloc `SpecFromIterNested::from_iter` specialization.
The inlined oracle lookup, share arithmetic, debit and two diagnostics bind
this specialization to clearinghouse risk. Only the first row in the table
is proposed as a new window. All addresses are original ELF VAs.

| Full FDE start and role | Bytes | Raw equal | RELA fields | Equal outside RELA |
|---|---:|---:|---:|---:|
| 0x3db8470 collector | 1299 | 1209 | 23 | 1207/1207 |
| 0x44dcf80 share closure | 548 | 496 | 14 | 492/492 |
| 0x37c5ba0 B-tree next | 548 | 532 | 4 | 532/532 |
| 0x43bd910 reserve | 142 | 130 | 3 | 130/130 |
| 0x43bd550 finish grow | 233 | 217 | 4 | 217/217 |
| 0x1680c10 Option unwrap failure | 25 | 17 | 2 | 17/17 |
| 0x1680cbf bounds panic | 61 | 49 | 3 | 49/49 |
| 0x141e264 allocation error | 21 | 13 | 2 | 13/13 |

The caller at 0x4474a92 passes 72 bytes of position iterator and five
pointers. It passes the result to 0x3cc5d00 at 0x4474aa2. Both loops
advance 72-byte flat rows or call 0x37c5ba0. They skip a zero signed size
at value+16 and a nonzero u32 at value+0. Replacing `mode == 0` by the
broader `mode != 1` from the shortfall model preserves the extent and
all 23 relocation offsets. It changes four unmasked bytes at +169, +170,
+556 and +557, the comparison immediate and following branch in each loop.

The first accepted row comes from 0x44dcf80, with the full key by value.
After allocating 128 bytes, 0x3db85be..0x3db8614 copies the remaining
112-byte iterator onto the stack. The second loop inlines the closure.
The five captures at offsets 72, 80, 88, 96 and 104 hold the vector
descriptor pointer, u64 total pointer, an unread pointer, signed scale
pointer and mutable signed balance pointer respectively. Names are inferred.

The index is `key % 10000` into 96-byte rows. The +32 mark must fit a
signed word and its signed product with size must fit i64. These checks
precede the zero-total skip. The share is the product's unsigned magnitude
divided by total in binary64, then multiplied by scale and converted with
the finite clamp and truncation. The output is four words, in order
`(key, size, share - product, product)`. Both that subtraction and
`balance - share` report overflow before saturating if the sink returns.
The later debit at 0x3db881d precedes reserve at 0x3db883e.

## Build and checks

Run at repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
rustfmt, Python 3.12, Capstone 5.0.7, pyelftools 0.32 and a native C
build toolchain. Start with an unused `work/risk-ratio` for clean builds.

```sh
p=research/work-items/RE-007-risk-ratio-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
bash "$p/run.sh"
```

The short check replays the saved objects against the pinned ELF.
[run.sh](run.sh) builds two independent outputs and a test executable
with `-O -Coverflow-checks=yes -Clto=thin`. It reuses `book`, `rows`
(four codegen units) and the locked vendored tikv-jemallocator 0.6.0
dependency from `src/node115-risk-initial-shortfall`, plus the conversion
from `src/node115-risk-ntl-share/qtys`. Other probe crates use 16 codegen
units. The standard library source prefix is remapped to the compiler
commit for stable B-tree locations. The allocator dependency emitted
two existing cfg warnings for `mipsel` and `powerpc64le`.

A first trial with subtraction in the collector module emitted an
881-byte body calling the share helper twice. Isolating signed subtraction
in [amounts.rs](amounts.rs) allows ThinLTO to inline just the later share.
An alternative same-crate submodule also produced the same collector body.
The original crate graph remains unknown.

[records.json](records.json) retains body hashes, raw difference offsets
and every relocation for [bodies.bin](bodies.bin), a concatenation of
unmodified compiler STT_FUNC bodies. [offline.log](offline.log) includes
both byte streams, fixture results and the classifier counterexample.
Only PC32, PLT32 and GOTPCREL fields of width four and addend -4 are
excluded from the byte metric. The verifier also checks every displacement
against its specified destination, all direct and RIP-relative operand
offsets, GOT addends, the unwind PLT import, five numeric pool entries,
panic strings and Location records. Capstone 5.0.7 reports width two on
some 66-prefixed loads and comparisons. For these FDEs each RIP field ends
the instruction. The checker requires exactly four remaining bytes and
checks the signed displacement against both decoders.

The two builds give identical selected bodies, relocations and object
frames. The linked files differ in the build ID and three debug sections.
The fixture binary calls the same collector through `gather` and reproduces
all eight bodies with the same relocation offsets and kinds. The collector
has 293 instructions ending at 0x3db8983. Its CIE, personality and five
LSDA entries at 0x30ca84 agree. The probe CFA program has four extra
trailing DW_CFA_nop bytes. The tree call, reserve and saturation calls,
and panic sites have landing pads at +1260, +1258 and +1262 respectively.

Seven [fixture tests](cases.rs) cover layout, skipped rows, full keys,
all nonempty first-span splits at lengths 1/4/5/64/65, a 1,500-row
tree, rounding order, both saturation directions and panics before
and after debits. All 27 prior semantic mutations were rejected. The
collector checks also reject a bit flip at each of 1,299 bytes, including
92 inside RELA by placement, 23 symbol substitutions and two shifted
boundaries.

## Linked replay

The [second build](CONNECTED.md) links the collector to the reconstructed
overflow recorder, its map insertion and the five allocator functions.
Both executables match all 15 FDEs outside their 491 relocation fields.
The [linked log](connected.log) includes the seven semantic tests.
Only the collector adds a new comparison window.

## Limits of the initial build

The source panic locations differ from the target paths and coordinates.
The tree locations agree after the stated compiler path mapping. There
is no collector vtable operand. The linked event counter is 68 bytes,
while 0x4524e40 is 369. The allocator links are bound by role. Four
allocator bodies differ in extent (probe/target malloc 178/194,
sdallocx 152/165, realloc 3784/7975, mallocx 4847/12182). The 11-byte
rallocx wrapper is unchecked. Panic internals beyond the measured
helpers, actual unwinding, economic units, caller-wide behavior and
whole-ELF identity remain open. The linked replay checks returning diagnostics.
Contention and unwinding in the recorder remain open.
