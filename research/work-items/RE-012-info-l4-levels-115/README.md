# RE-012 #3921 · L4 side traversal in spot and perpetual snapshots

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Info API, source base 052f78f12f. All addresses are ELF VAs, ends
exclusive. One 720-byte Rust symbol, two disjoint target FDEs.
Neither is raw equal. Both match after nine reference placements each.

## Observations

| Target | Two calls from the builder | Renderer | FDE | LSDA |
|---|---|---|---|---|
| 0x22ef4c0..0x22ef790 | 0x23dcda9, 0x23dcdc8 | 0x23db9b0 | 0x10efa64 | 0x20c204 |
| 0x22ef790..0x22efa60 | 0x23dc509, 0x23dc52b | 0x23dbe90 | 0x10efab8 | 0x20c240 |

The [snapshot builders](../RE-012-info-l4-cross-crate-115/) pass
the two sides at book +0xa8 and +0xc8. At +0x49 each collector
copies the root from RAX to R8 before testing RAX. A null root
skips the load at +0x55. The tree path calls 0x2389af0 at +0x185.
The ring path steps 136 bytes. At +0x193 a level tag unequal
to one skips the level. The unsigned comparison at +0x1cc
stops the chain at or above the slot count. The stride is 272,
the slot tag 2 at +0x1e7 also ends the chain, and the 20-byte
key comes from slot +248. At +0x220 the two functions call
different row renderers. Their targets are covered in the
[order projection](../RE-012-info-order-slab-115/).

## Compiled comparison

The [previous build](../RE-012-info-collector-order-115/) left
nine bytes unequal per function. [build.sh](build.sh) reuses that
MIT projection. It exports the map and iterator state in a separate
crate without the constructor inline hint. A local newtype keeps
the specialized tree step in the consumer. Moving that step too
produced a six-byte GOT call where the target has a five-byte
direct call. Both crates now use rustc 1.95.0, two codegen units,
-O, checked overflow and edition 2024. The consumer retains the
earlier disable-tail-duplicate setting. No original flags or crate
graph are inferred. The probes are never linked or executed.

[census.py](census.py) finds only these two matches among the 88
unique 720-byte FDE candidates. [bodies.bin](bodies.bin) stores the
one unmodified function section once. Each target has 688 raw equal
bytes and all 684 bytes outside the fields agree. [census.json](census.json)
preserves the original and placed bytes and the two field lists.
Each four-byte PLT32 or GOTPCREL relocation receives destination
plus addend −4 minus field VA. All 720 bytes then agree in each
case. CIE, 84-byte FDE and 60-byte exception table agree including
personality and frame references. No register, branch or instruction
order normalization is used.

Changing the renderer binding at +0x221 to the other row function
breaks both matches. Each single-byte destination shift and each
low-bit flip outside the fields also breaks equality. Disabling
scheduler fusion recovers the earlier negative body byte for byte.
Compiling a slot-tag-3 control changes only +0x1ea from 2 to 3.

## Reproduce

Run at repository root in fresh directories. The probes use the
sysroot, the existing level model and its MIT row type. [offline.log](offline.log)
records versions, object hashes and results.

```bash
set -eu
p=research/work-items/RE-012-info-l4-levels-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
make fde-index
for d in work/i154/G work/i154/H; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d"
done
for f in work/i154/G/{libmaps.rlib,{main,fusion,tag}/*.o}; do
    cmp "$f" "work/i154/H/${f#work/i154/G/}"
done
```

The inferred level, slot and link types remain projections. The
tree and render wrappers model call boundaries. Their local
implementations receive no credit. This comparison does not
establish a global link, behavior on cyclic slot lists, all
indirect references or the component denominator. No vtable
operand identified and no gate requested. Next isolate the
remaining spill order in the zero-DEX collector at 0x2379b70.
