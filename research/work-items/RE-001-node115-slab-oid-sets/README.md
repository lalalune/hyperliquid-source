# RE-001 #3929 · Collecting live slab IDs and secondary keys

Orderbook allocation, rust-alloc dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5. Can the two owner snapshots be explained by the
same compiler-generated collector including the secondary stream?

## Observations

S3 rows 17011 and 17031 have empty attribution. Each range is one
complete FDE in ELF virtual addresses with a separate exception table.

| Interval | LSDA | Caller FDE and call site |
| --- | --- | --- |
| [0x22ba390,0x22bad85) | 0x2094c4 | 0x23e4c80 at 0x23e51a9 and 0x23f64c0 at 0x23f665e |
| [0x22bf3b0,0x22bfda5) | 0x20984c | 0x23e3680 at 0x23e39b8 |

The [cancel path](../RE-006-node115-owner-target-snapshot/) traces
the first result into cancellation by OID. The second caller builds
the input at rsp+0x30, stores the arena reference at rsp+0x78 and
starts consuming the returned tree at 0x23e39bd. Its later owner
removal is described in [user removal](../RE-006-user-remove-4ddf270/).

Both collectors copy 152 bytes of state. The first cursor walks a
B-tree of indices. An index at or beyond the arena length and a slot
tag of 2 both loop without yielding. Live slots have stride 272 and
supply a qword at +240. The second cursor starts at +80. Its flat
arm advances by 224 and uses both ring spans. The tree arm calls
0x2389d20. Each yields the leading qword key. Input exhaustion before
the first yield gives an empty descriptor. Otherwise capacity starts
at four or the larger size hint plus one (saturating). A singleton
bypasses sorting. Two through twenty use inline unsigned insertion
sort and larger counts call slot 0x64e4df0. Both call 0x243c310.

## Interpretation and comparison

Rust emits BTreeSet::from_iter for a chain of filtered slab IDs and
L1Map keys. The secondary payload is a layout representative. Its
fields and exact application meaning remain unknown. Both links
agree on .text and comparison records. One 2,549-byte compiled body
is stored once. The verifier requires the two placements to agree
on all 21 destinations, including both panic locations.

| Target | Raw equal | Equal outside fields | Rejected mutations |
| --- | --- | --- | --- |
| 0x22ba390 | 2,473/2,549 | 2,465/2,465 | 2,574 |
| 0x22bf3b0 | 2,469/2,549 | 2,465/2,465 | 2,574 |

Two normalized-only comparisons. The only masks are four-byte
PLT32, PC32 and GOTPCREL fields from .rela.text. census.json retains
offsets, addends, symbols, both destinations, FDEs and raw differences.
The four LEAs resolve on both sides to alloc/src/collections/btree/navigate.rs
at line 534 column 47 and line 161 column 36 with the rustc commit path.
The 53-byte call-site tables and headers agree. CFI matches excluding
placement fields and trailing DW_CFA_nop padding. The verifier checks
personality pointers, memcpy imports and unwind PLT. It rejects each
omitted field, single source byte mutation, target displacement change
and one-byte boundary change. Removing the vote sort gives 335 bytes.

The probe's five-byte step jumps to a B-tree iterator matching 521/537
raw, and bulk build matches 209/228 raw. Both match outside relocation
fields. Nested destinations remain open. The reserve and large sort
helpers are 117 and 296 bytes versus 142 and 277. No helper credit.
No vtable reference observed here. Indirect callers, complete data
and unwind integration and whole-ELF identity remain open. No gate
requested. Next compare the large sort at 0x4f3b740 with promotion enabled.

## Replay

Use Linux x86-64 with Rust 1.95.0 (59807616e), cached locked crates,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. From repository root run

```sh
p=research/work-items/RE-001-node115-slab-oid-sets
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$p/build.sh")
python3 -B "$p/census.py" "$tmp" >work/slab-oid-sets.log
diff -u "$p/offline.log" work/slab-oid-sets.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Static only. The [round build](../RE-001-round-22bc500/build.sh)
supplies the staged L1Map and locked allocator. build.sh instantiates
the qword sort in base_types to recover the indirect sort call. The
final links use checked overflow, opt-level 3, ThinLTO, ten codegen
units, --emit-relocs and -disable-licm-promotion to preserve cursor
loads inside the loops. These are probe settings. Use --write for
regeneration and --register then make catalogue for initial registration.
