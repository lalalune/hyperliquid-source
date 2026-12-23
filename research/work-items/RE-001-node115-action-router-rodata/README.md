# RE-001 #3929 · Five Action dispatch tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`. Reference `8eca1a963ac63349a8d41222ea03c3a0b34c3dff`.
Can the compiled RE-010 switch consumers reproduce all 460 local branches,
including shared arms in both MultiSig decisions?

## Reproduce

From the repository root with rustc 1.95.0, Python 3.12.3, Capstone 5.0.7
and GNU objdump 2.42. Static only. No captured code executes.

```sh
p=research/work-items/RE-001-node115-action-router-rodata
for i in a b; do
    bash "$p/build.sh" "work/router-$i"
    python3 -B "$p/router.py" "work/router-$i" >"work/router-$i.log"
    cmp "$p/offline.log" "work/router-$i.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `--discover --register` on the Python command to regenerate the data
shard. Discovery searches other complete consumers as well. Only the five
specified addresses enter this packet. In particular two additional core
sort candidates at 0x7c9d30 and 0x7c9d94 are excluded. The first failed
the unplacement check in `variants.original_body` on a code operand.
The second was not independently confirmed.

## Evidence

All intervals below are ELF VAs with exclusive ends. The table VAs equal
file offsets. Each extent is a complete 368-byte allocated input section
with 92 R_X86_64_PC32 records, four bytes apart. Consumers are registered
full FDEs. Names follow the independently authored RE-010 Rust sources.

| Table | Consumer and length | LEA | Role | Distinct targets |
| --- | --- | --- | --- | ---: |
| 0x609f00..0x60a070 | 0x2bda7c0 + 2661 | 0x2bda83c | central | 92 |
| 0x60a080..0x60a1f0 | 0x2bdb5b0 + 865 | 0x2bdb5c8 | key selector | 36 |
| 0x60a360..0x60a4d0 | 0x2bdbaa0 + 4293 | 0x2bdbb1f | direct | 92 |
| 0x79afb0..0x79b120 | 0x36c30f0 + 133 | 0x36c3105 | classifier | 7 |
| 0x927b08..0x927c78 | 0x55f99b0 + 4297 | 0x55f9a1b | timed | 92 |

The selector sends 56 indices to +69. The classifier sends 83 to +37.
The routers each have 92 distinct destinations. Relative to direct, the
timed local destinations move by −20 for 76 indices, −19 for seven and
+4 for nine. A single base adjustment therefore fails. The raw xrefs,
symbol names and compiler body digests are in [records.json](records.json).

## Implementation and comparison

[build.sh](build.sh) compiles the existing dispatch-switches roots, the
router-mode-guard source variant and the key-selector-body and classifier-body
inputs with their pinned rustc options. No new Cargo graph. The registry
source for each of central, selector and classifier already has all
100, 30 and two operands placed respectively. Check the full hex against
the consumer, comparing the compiler body outside its relocation fields.
For direct and timed, undo only the two and 48 previously placed fields
and require exact compiler input recovery. Code operands remain layout
inputs. This adds no code or external destination credit.

The shared switch comparator derives the table base from the RIP operand
and places each compiler addend as S + A − P using the consumer section
and the address of that cell. Input cells start at zero. No target table
bytes or normalization masks supply the result. [linked.bin](linked.bin)
concatenates the outputs in address order. They agree with the previous
RE-010 central and MultiSig layout files where available. Independent
objdump decoding requires all destinations to be local instruction starts.

## Results and limitations

[offline.log](offline.log) records 1,840/1,840 equal bytes in two builds.
Each table rejects ±4-byte shifts and single-bit corruption at the start,
middle and last byte. All 20 ordered substitutions differ both as vectors
of local destinations and as placed bytes. The five tables count once each.
No handler semantics, external helper closure, GOT, unwind, intervening
padding, full link or acceptance gate is claimed. Next check the core
sort consumers against their original pre-placement objects.
