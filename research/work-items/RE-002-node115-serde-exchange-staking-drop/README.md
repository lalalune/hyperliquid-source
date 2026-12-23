# RE-002 · CStaking drop on Exchange deserialization errors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses and exclusive ends. Inputs pinned in [inputs.sha256](inputs.sha256).

## Which destructor runs on the upper visitor's failure path?

The 15,510-byte Exchange visitor at 0x2fe66b0 calls 0x302a740 at
0x2fe7590 and 0x2fea212. On the alternate sequence path 0x185f330 the
same offsets call the [1,236-byte form](../RE-008-staking-cstaking-drop/).
The two forms cannot share one compiled extent. At the upper destination
the stakes epoch goes to 0x3004950. A set at +0x2d8 consumes an iterator
at 0x39094e0. Both signer clock trees consume the same iterator specialization
at 0x3905a40. The profile and proposal small arms call 0x458e950 and
0x458eed0 and reload capacity for 112-byte and 160-byte rows.

[probe.rs](probe.rs) keeps compiler-generated drop glue for CStaking
and its first epoch field. Six ordinary consuming set or map iterators
retain the six distinct inlined tree-walk specializations. The private
build uses the [typed state decoder](../RE-008-fam-a-order-decoders/)
and substitutes Hash32 for the User proposal key, following the 160-byte
proposal evidence. This is a layout hypothesis. It leaves the actual
proposal key type and wire encoding open. The import limit of 45 is
a reproducer setting. With no walks the compiler gives 969 bytes.
With the walks and its default import limit it gives 1,896 bytes.

## Whole-symbol comparisons

Among 63 text FDEs of size 1,902, these three match outside exactly 47
four-byte compiler relocations each. The sites in the last column are
the starts of [3,627-byte state owners](../RE-002-node115-perpdex-owner-drop/).
Each owner calls the listed destructor at offsets +370 and +3349.

| Target FDE | Raw equal | Outside relocations | State owner |
|---|---:|---:|---|
| 0x302a740..0x302aeae | 1,738 | 1,714/1,714 | 0x3007980 |
| 0x3d0df30..0x3d0e69e | 1,724 | 1,714/1,714 | 0x3cf1010 |
| 0x3f3d430..0x3f3db9e | 1,724 | 1,714/1,714 | 0x3f22170 |

The complete object section in [bodies.bin](bodies.bin) is unplaced.
[records.json](records.json) includes every raw difference and the matching
CFI program, CIE outside the personality field and 144-byte LSDA for each
copy. All 47 single field omissions and all 1,714 single-bit changes
outside the fields reject the first comparison.

## Placement and remaining gaps

Ten sdallocx and one panic-in-cleanup GOT references use slots checked
against the earlier [formatter](../RE-001-node115-lock-name/) and the
ELF dynamic relocations. The PLT jump for _Unwind_Resume resolves to its
named import. For the other 35 fields of 0x302a740, replay uses observed
destinations with the object addend and position. This gives 1,902/1,902.
Of the 25 distinct direct internal child symbols, nine match their target
outside child relocations. All nine have multiple possible addresses.
The other sixteen have different extents in this build.

For the two further copies the replay keeps distant callee and GOT
addresses fixed. For each of the twelve helpers within 0x40000 of the
first destructor it enumerates same-size FDEs within that radius of the
new site. It compares entire helper instructions, carrying external
relative transfers and RIP-relative operands as edges. Each edge must
lead to the same address or a peer with identical instruction bytes and
outgoing destinations. Nine local helper families are unique. For the
other three the lowest address reproduces the rank of the first copy's
helper. This order rule and radius were checked after examining the
siblings. They are empirical. The replay does not select by inspecting
the siblings’ recorded call displacements. Both emitted bodies give 1,902/1,902
without a comparison mask after placement. All 13 and 14 alternate
single-helper choices respectively fail. This transfer test depends on
the first copy and on the local layout. It leaves independent placement,
the full compiler environment, the visitors and the whole ELF open.

## Offline replay

From the repository root, with Rust 1.95.0, Python 3, Capstone 5.0.7,
GNU c++filt and the checked-in vendor sources, run the following commands.
No captured executable runs. Two fresh build directories gave identical
[replay output](offline.log), records and object bodies.

```sh
p=research/work-items/RE-002-node115-serde-exchange-staking-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/staking-drop-a
python3 -B "$p/rebuild.py" work/staking-drop-a
bash "$p/build.sh" work/staking-drop-b
python3 -B "$p/rebuild.py" work/staking-drop-b
```
