# RE-009 #3923 | ABCI history split with inlined ring search at 0x2dd0b50

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 5d9d84b7d6. Static ELF virtual addresses. ABCI calls this
function, which follows the foundation ownership of the
[other L1Map splits](../RE-009-node115-abci-history-split-off/README.md).
Only the parent is a candidate for new coverage. No gate change.

## Observations

FDE 0x11a617c covers [0x2dd0b50,0x2dd117e). Direct calls at 0x2d24598
and 0x2d26f21 in 0x2d23610 and 0x2d25620 reach the entry. The two
sites are checked individually. The complete 1,582-byte compiler
function matches at 1,507 raw positions and all 1,506 outside its 19
RELA fields. The denominator here is one distinct parent, zero raw
matches, one relocation-qualified match, zero mismatches.

The [explicit two-slice probe](../RE-009-node115-abci-history-inline-split/README.md)
leaves 17 differences in register selection and zeroing order.
[split.rs](split.rs) specializes the implementation for a 32-byte
payload and uses VecDeque::partition_point directly. With six codegen
units, both the head load at 0x2dd0c0f and the key load at 0x2dd0c35
now use the same registers as #115. The empty path at 0x2dd0d1c
also agrees. The compiler emits the search inside the parent, in
contrast to the separate call in 0x2dd1b80. The build settings show
one way to obtain these bytes. Original source types and flags remain
unknown.

## Reaching the helpers

Each row below is a full function followed from the object symbol,
including any promotion suffix. All nine rows and the parent qualify together in
one eight-unit build. It keeps BTreeMap::append and FromIterator
with both Vec and vec::IntoIter inputs live. Two independent builds
repeat all ten symbols, code bytes and relocation records. Only
the parent is registered here.

| VA | Role inferred from source | Raw | Outside RELA | FDE | LSDA bytes |
|---|---|---:|---:|---|---:|
| 0x1cd02a0 | Calculate split length | 313/313 | 313/313 | 0xce4cb8 | none |
| 0x237bed0 | Collect tree rows | 622/673 | 617/617 | 0x10fefa0 | 64 |
| 0x2444fa0 | Iterator dying_next | 906/938 | 906/906 | 0x110cfcc | 20 |
| 0x2e020b0 | Map drop | 163/171 | 163/163 | 0xd975b0 | none |
| 0x1cd0ee0 | Split tree | 2155/2267 | 2155/2155 | 0x10a969c | 20 |
| 0x1ccf470 | Merge nodes | 895/946 | 894/894 | 0xce4ba0 | none |
| 0x1cbe250 | Steal from left | 763/827 | 763/763 | 0xce359c | none |
| 0x231e050 | RawVec reserve | 130/142 | 130/130 | 0xcff7d4 | none |
| 0x231dc90 | Finish growth | 217/233 | 217/217 | 0xcff6c0 | none |

The collector and map drop call the same dying_next as the parent.
The tree split calls the merge twice and the left steal once.
The verifier binds the panic strings and Locations by content, including
navigate.rs at 600:48 and 198:39, the node split assertion at
node.rs 1723:13, and the shared slice-length assertion at 1876:5.
It checks all ten frame programs and four exception tables.
No padding adjustment is needed for the combined build. The earlier
six-unit collector has four extra terminal DW_CFA_nop bytes.
All 60 parent LSDA bytes at 0x2827e8 agree in full.

The ten unique functions total 8,092 bytes. One matches raw and
nine qualify after excluding the recorded RELA fields. The totals
are 7,671/8,092 raw and 7,664/7,664 outside RELA. All 107 fields
across 43 distinct references agree with the target placements.
Each field rejects an independent one-bit displacement mutation.

Only four-byte PC32, PLT32 and GOTPCREL object fields are excluded
from the text comparison. For every field the verifier checks the
observed symbol role, computes S + A - P at the inferred target
placement and requires the signed value from the ELF. It checks
consistent destinations for repeated symbols. These are conditional
on #115 addresses. This does not reconstruct linker layout.
[compiled.json](compiled.json) records the configurations, exact
masks, native and source digests, helper bytes, frame data and controls.
[body.bin](body.bin) is the unmodified parent object body.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12 and
Capstone 5.0.7. The script invokes
`rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings -Clto=thin -Ccodegen-units=6 --target=x86_64-unknown-linux-gnu --emit=obj --out-dir <temporary> split.rs`.
For the combined probe, verify.py substitutes the
[allocator with realloc](../RE-009-node115-abci-history-promote/growth.rs),
inserts append, the two collection consumers and Vec::reserve for a
64-byte aligned layout in a temporary copy and uses `-Ccodegen-units=8` with
the same remaining flags. No Cargo dependencies or captured execution.

```sh
D=research/work-items/RE-009-node115-abci-history-split-search
python3 -B "$D/verify.py" > work/split-search.log
cmp "$D/offline.log" work/split-search.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_abci_history_split_off_115.py
```

Both six-unit probes reproduce the parent. Five units also give the
same object bytes. Four give 1,262/1,506 outside RELA and sixteen give
1,333 bytes. An inclusive predicate gives 1,591 bytes, a 24-byte value
gives 1,566, and demotion below 31 changes offsets 354 and 821.
All three search operand mutations fail comparison. Flipping one bit
in each parent displacement changes its decoded destination.

## Inference and remaining gaps

The returned ring starts at the first key greater than or equal to
the argument. Each tree half demotes below 32 rows. The 40-byte row
layout does not establish the payload type. No vtable reference was
observed in this path. The six-unit tree split measures 2,923 bytes.
Making append live brings it to 2,267 but changes dying_next to 958.
The combined build resolves both discrepancies. The collector reserve
call reaches 0x231e050 and then 0x231dc90. The four growth references
resolve via the GOT to malloc, mallocx, realloc and rallocx. The extra
consumers keep these shared specializations available to the probe.
Their presence in the original ABCI callers is unproven. Allocator,
panic, import and unwind implementations and whole-component identity
remain open. Next compare the caller-side handling of the returned
map at 0x2d24598 and 0x2d26f21.
