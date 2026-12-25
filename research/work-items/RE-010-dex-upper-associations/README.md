# RE-010 #3920 · HIP-3 and outcome permission loops

Dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs and exclusive ends. Two distinct vendored rmp-serde
FDEs, one unplaced instruction sequence. Both compiled specializations
are present together. No extra credit for aliases, callers, keys or helpers.
0x52df900 is registered under dex-registry, 0x5274280 under exchange, the
[owner](../RE-007-node115-dex-registry-outcome-owners/) of its only caller
and of its key enum.

## Observations

| Caller +205 rel32 | collect_seq | FDE / LSDA | Raw equal | Outside RELA |
|---|---|---|---:|---:|
| 0x53638e0 | 0x5274280..0x52748f3 | 0x1339074 / 0x39d390 | 1576/1651 | 1567/1567 |
| 0x4da9950 | 0x52df900..0x52dff73 | 0x133fdb4 / 0x3a1714 | 1577/1651 | 1567/1567 |

The existing 218-byte association writers have identical fixed code.
Each hands off an iterator over a tree or two ring slices. The two
1,651-byte bodies use the same CIE at 0x103d604 and differ in two
destinations among 21 fields. At +676 the buffered pair writers
are 0x531a7a0 and 0x5312380 respectively. At +845 the direct key
writers are 0x4d7ca30 (203 bytes) and 0x54a2bf0 (785 bytes).
The former dispatches five actions through 0x914678, from
registerAndAssociateNamedOutcomeFromTemplate to settleQuestion.
The latter dispatches 16 through 0x9266dc, including registerAsset,
setFundingClamps and hip3Star. The replay follows the compiler's
symbols and checks the full key writers outside relocations,
all 21 label byte strings and every relative dispatch entry.
Swapping the direct key destinations survives masking but fails
placement and the required key length in both directions.

The association uses 32-byte ring records. The model of action keys
paired with sets of users is based on the [lower HIP-3 comparison](../RE-010-dex-sub-deployer-loop/)
and the two key dispatches. Set element identities remain inferred.
At 0x52dfb74 and 0x52dfc12 the fallible writer emits fixarray 2
directly. Both loops still call 0x57ceba0 for the variable outer count.
Oversized counts take the buffered path. Overflow points to encode.rs
line 525 column 17. A common tree-next target at 0x5134a00 corresponds
to two identical unplaced helper bodies in this build.

## Reproduce

Linux x86-64, Python 3, pyelftools 0.33 and rustc 1.95.0 (59807616e,
LLVM 22.1.2). From the repository root run

~~~sh
p=research/work-items/RE-010-dex-upper-associations
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-upper-associations.log
cmp "$p/offline.log" work/dex-upper-associations.log
objdump -d -Mintel --start-address=0x5274280 --stop-address=0x52748f3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x52df900 --stop-address=0x52dff73 artifacts/node/115/hl-node
~~~

[association.rs](association.rs) adapts the same MIT batch 8 iterator
and consumers as the lower probe. The [driver](census.py) copies the
batch 10 harness from 9a8b13e0d1, replaces the library root, uses
temporary rmp 0.8.14 and rmp-serde 1.3.0 copies, and builds locked,
offline release with checked overflow, ThinLTO, five jobs, 24 library
units, import limit 100, v0, saved objects and a vendor path remap.
Neither the captured binary nor the probe runs.

UnknownLengthCompound::from gets inline(always). Leaving write_marker
unchanged and adding inline on write_array_len gave the right length
but seven fixed differences at +146..+152. LLVM passed the inner
pointer. Making FallibleWriter visible and taking the address of
write_array_len inside a generic rmp-serde consumer preserved the
outer pointer. This tests compiler context. Original attributes and
visibility are unknown.

## Checks and limits

The replay checks [unplaced code](bodies.bin), [records](census.json)
and [output](offline.log), canonicalizing LLVM numeric suffixes only
in the report. Both callers and loops match after placing 44 four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. All single omissions,
opcode mutations and placed-field mutations fail. The driver checks
four RELATIVE slots, the resume import, CFI and LSDA. No vtable
references observed. Placements use observed destinations.

Seven supporting bodies qualify. Four previously registered callees
differ in size here. Tree next measures 502 vs 534, tuple element
275 vs 287, tuple end 504 vs 489 and array length 1031 vs 735.
The remaining transitive calls, independent link layout, value semantics
and full component identity stay open.
