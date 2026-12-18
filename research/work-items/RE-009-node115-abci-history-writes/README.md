# RE-009 #3923 · Height and value provenance for both end-root histories

Component abci, node #115 Linux x86-64, ELF virtual addresses.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e63905d80d plus the history-split-search and history-retention packets.
Static only. No new registry credit or gate change.

## Question and observations

Which 40-byte rows enter the two maps before the reverse-rank checks?
In [0x2d25620,0x2d275c3), FDE 0x119bd3c, both keys come from the
same load at 0x2d2563e. The caller loads a pointer from its second
argument +0x450 and reads the qword at +0x28 into r15. The two
32-byte values come from **different** calls.

| Context field | +0x400 | +0x3e0 |
|---|---|---|
| Value producer | 0x2d25712 → 0x2bb37c0 | 0x2d26391 → 0x452aab0 |
| Result buffer from rsp | +0x110 | +0x1c0 |
| Store key at rsp+0xe8 | 0x2d2571c | 0x2d26535 |
| Tree under 32, collect | 0x2d25821 → 0x235c070 | 0x2d265fc → 0x237bed0 |
| Ring search using key address | 0x2d25925 → 0x24c7660 | 0x2d266e0 → 0x24c7660 |
| Ring miss at length ≥64, promote | 0x2d25989 → 0x23b34d0 | 0x2d2673f → 0x23a9160 |
| Ring insertion | 0x2d25a6e → 0x24bc480 | 0x2d26803 → 0x24bcd50 |
| Tree insertion | 0x2d25c2d → 0x26d9cb0 | 0x2d269bd → 0x26de2a0 |
| Occupied row overwrite | 0x2d25bec | 0x2d2697c |
| Next length guard | 0x2d25c57 | 0x2d269ec |

The first value also flows to the input of the second producer.
At 0x2d26391 the words at rsp+0x10 and +0x18 point to a copy of
that first value and the key at rsp+0x90 and +0x58 respectively.
The branch at 0x2d262ae can bypass the second write entirely.

[flow.py](flow.py) decodes the full FDE. From the fixed-stack entry
at 0x2d25631 up to 0x2d27112 it follows both arms of conditional
branches and intersects facts at joins. This checks the temporary
reuse of r15 for the context in both demotions, including the two
restores from rsp+0x70. For ring insert it checks the complete key
and two value halves at rsp+0x90, +0x98 and +0xa8. For tree insert
it checks the map pointer and key at rsp and rsp+8 and the source
pointer in rdx. On hits both 16-byte stores use the same producer
as on misses. [compiled.json](compiled.json) includes selected raw
instructions, object code, all comparison fields and frame records.

## Interpretation

The +0x400 map records ABCI roots by height. The +0x3e0 map records
the derived L1 hashes at the same heights on the snapshot branch.
These names draw on [the producer chain](../RE-008-third-step-caller-115/README.md)
and [hash inputs](../RE-008-l1-hash-input-115/README.md).
The byte flow establishes the distinction without assuming how the
hash algorithms work. The [retention checks](../RE-009-node115-abci-history-retention/README.md)
then select the greatest 50 keys. In a ring maintained solely by
successful insert-and-trim steps starting empty, the pre-insert
length stays below 64. The promotion branch matters for larger
incoming maps. Their reachability in a running node remains open.

## Implementation and comparison

[rows.rs](rows.rs) instantiates the repository L1Map with u64 keys
and 32-byte values. [support.rs](support.rs) keeps push and
collection live across a crate boundary. Both are object probes.
The 1,350-byte update probe is shorter than the 8,099-byte parent.
It inlines tree entry work that the target calls separately.
The comparison follows exact symbols from the update's RELA fields.
LLVM aliases several insertion sorts, so frame lookup uses the
symbol's actual section index.

| Complete helper VAs | Role | Raw equal | Outside RELA |
|---|---|---:|---:|
| 0x235c070, 0x237bed0 | tree rows to vector | 1,244/1,346 | 1,234/1,234 |
| 0x23b34d0, 0x23a9160 | ring to tree | 768/838 | 766/766 |
| 0x24bc480, 0x24bcd50 | ring insert | 478/522 | 474/474 |
| 0x24c7660, 0x26d15a0 | search and small sort | 475/475 | 475/475 |
| 0x1cd5b10, 0x1cbe250 | bulk insertion and rebalance | 2,457/2,597 | 2,457/2,457 |
| 0x2444fa0, 0x24dee50 | tree drain and wrapped copy | 1,604/1,663 | 1,595/1,595 |
| 0x231e050, 0x231dc90 | reserve and allocation | 347/375 | 347/347 |

Across these 14 distinct FDEs, 2 bodies agree raw and 12 qualify
only after excluding the 117 four-byte ELF PC32, PLT32 and GOTPCREL
operands, all with addend −4. Raw total 7,373/7,816. All 7,348
remaining bytes agree. The two map specializations are compared
separately. Their shared helpers count once. The promotion functions
use different sort slots, 0x64e57c0 → 0x4f42bf0 and 0x64e5498 →
0x4f3aa80. The insert functions use different growth slots,
0x64e5d60 → 0x57fdec0 and 0x64e5da0 → 0x57fefc0. These are
RELATIVE bindings only. The verifier checks local calls, imports,
panic text and Locations, including vec_deque/mod.rs 2431:9.
All 14 frame programs agree after resolving reference fields and
checking four extra zero frame-padding bytes in the object for
0x2444fa0. The six exception tables agree in all 256 bytes.

The shared collector at 0x2347ba0 is 711 bytes. The referenced
symbol in this build has only 450 bytes. A separate five-unit
build of the [MIT collection probe](../RE-002-node115-alloc-ring-row-units/probe.rs)
with the same concrete row and insert operation gives 691/711 raw,
691/691 outside five fields, matching frame and 16 LSDA bytes.
Two units give 706 bytes. No joint match is claimed for that edge.
A separate nine-unit build follows the actual insert_entry reference
in a 1,135-byte update probe. It changes the allocator link name to
`_rjem_malloc` following the [outcome insert probe](../RE-009-node115-abci-outcome-map-insert/README.md).
The two complete 292-byte functions at 0x26d9cb0 and 0x26de2a0
agree in 268 bytes each raw and 268/268 outside six references each.
Their direct calls at 0x26d9cf8 and 0x26de2e8 reach the same
3,062-byte insert_recursing at 0x1c80650. It agrees in 2,890 raw
bytes and 2,890/2,890 outside 43 references. All three frame programs
and the recursive insertion's 60-byte LSDA agree. With plain malloc
at nine units the emitted insert_entry is 221 bytes and the recursive
insert is 2,973. That update probe calls recursion directly. The
allocator name affects optimization of the new leaf's capacity
check at btree/node.rs 670:9. This comparison does not establish the
original flags.

All six register calls inside 0x1c80650 resolve to copy imports.
The memcpy load at 0x1c80861 feeds two calls through r12. The
memmove loads at 0x1c80c40 and 0x1c80f34 feed one and three calls
respectively. The last sequence saves the pointer from rbp to rax
and then r15. The verifier rejects intervening alternate branch
entries or clobbers, including call-clobbered registers.

The existing registry already contains the compared addresses,
including FDE twins. None is re-registered.

## Reproduce

From repository root, Linux x86-64, Python 3.12, Capstone 5.0.7.
[verify.py](verify.py) uses rustc +1.95.0 --edition=2024 -Copt-level=3
-Coverflow-checks=yes -Awarnings, an rlib and --emit=obj -Clto=thin
-Ccodegen-units=5 --target=x86_64-unknown-linux-gnu. The separate
ring build uses v0 mangling. The tree variant uses -Ccodegen-units=9. No Cargo dependencies. The two fresh
builds of each positive configuration must agree. Only the
independent Rust test runs.

```sh
D=research/work-items/RE-009-node115-abci-history-writes
python3 -B "$D/verify.py" >work/replay14.log
cmp work/replay14.log "$D/offline.log"
rustc +1.95.0 --edition=2024 --crate-name=up --crate-type=rlib -o work/libsupport14.rlib "$D/support.rs"
rustc +1.95.0 --edition=2024 -Awarnings --test "$D/rows.rs" --extern up=work/libsupport14.rlib -o work/test14
work/test14 --exact tests::insert_or_replace
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) includes 13 rejected parent mutations.
Each helper also rejects an opcode change and independently detects
a changed destination at every masked operand. The supplemental
test covers wrapped storage, both representations, hits and misses,
31/32, 50/51, 63/64/65 rows and the maximum key.

## Remaining gaps

The flow check assumes normal returns, SysV callee preservation,
the indicated output buffers and no unmodeled writes through aliases.
It tracks direct fixed stack slots, not arbitrary pointer stores.
It does not prove memory safety, feasibility of every CFG path, the
selector, unwind paths in the parent or hash contents. No vtable
reference was seen in the measured helpers. The original build graph,
linked placements and full ABCI identity remain open. Next test for a single build
preserving both the ring collector and tree insert.
