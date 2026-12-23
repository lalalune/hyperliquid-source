# RE-001 #3929 · Oracle receiver and optional annotation drops

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All coordinates are ELF VAs with exclusive ends. Static analysis only.
Reference f797e81e53 plus the bound-fields and map-drop-owners packets.
ABCI allocation, proposed rust-core dependency. No identity or progress change.

## Evidence

[check.py](check.py) follows two entries in the [dispatch inventory](../RE-001-node115-bound-fields/dispatch.tsv).
At 0x45042b3 the visitor loads 0x648df38 for receiver offset 328.
The drop pointer is 0x44e2170. The descriptor gives 432 bytes aligned
to eight. Its visitor 0x3918770 projects offsets 0, 400, 24, 176, 240,
272, 304, 336 and 368, reusing descriptor 0x646f170 for two fields.
The 152-byte group at +24 uses descriptor 0x646f0d0. Its visitor
0x364c610 projects four fields at 0, 32, 64 and 120.
The [earlier Oracle reconstruction](../RE-001-i3929-rust-core-p06-userstates-drop/)
and [row analysis](../RE-001-node115-oracle-row-cleanup/) support the
Oracle attribution. The nine projections include a 32-byte non-dropping
field at +400. The drop by itself would not recover that field.

A second 1,859-byte FDE has no ELF relative pointer to its start.
The calls at 0x3d93226 and 0x3d9347e from 0x3d93110 pass RBX+328
to 0x3d91d30. The calls at 0x44e2fe3 and 0x44e31ff from 0x44e2fc0
pass the same offset to 0x44e2170. Three further calls to the latter
occur in 0x446c200 and 0x447edf0. These are selected xrefs.
Three 679-byte parents are compared separately below.

At 0x3d1d5c7 the visitor loads 0x64785d0 for a 112-byte optional
field at +128. This packet registers the previously unregistered
[wrapper](../RE-001-node115-bound-fields/optional.py) and independently
checks its object relocation selects the annotation drop in the same
object. The branch at 0x3d115f5 leads to 0x3d0bff0. Its 189-byte
callee has 24 matches even after checking allocator destinations.
Only one wrapper binds the selected copy. Keep the callee's prior ID.

## Implementation and comparison

[field.rs](field.rs) uses a 96-byte vector element, a 16-byte key
and a 56-byte value whose first field is a nested map. Its two storage
arms are a deque and a tree. The compact outer and inner strides are
72 and 48. Plain fields and key types are layout substitutes. A
transparent wrapper keeps the tree destructor out of line at the
observed call boundary. This is a probe choice. No source wrapper
or original build flags are inferred. Four CGUs give 1,768 bytes.
Two 16-CGU builds with ThinLTO import limit 45 agree on the following
complete object symbols and target FDEs. The annotation probe uses
its existing 16-CGU settings.

| Start | End | Raw bytes equal | Fixed bytes equal | Operands |
|---|---|---:|---:|---:|
| 0x44e2170 | 0x44e28b3 | 1718/1859 | 1707/1707 | 38 |
| 0x3d91d30 | 0x3d92473 | 1719/1859 | 1707/1707 | 38 |
| 0x3d115f0 | 0x3d115fc | 8/12 | 8/8 | 1 |

Only two of 35 equal-length Oracle peers match outside the operand
fields. Nine cleanup calls differ, selecting seven distinct functions
per copy. Each of these fourteen functions also matches its compiled
callee symbol. The two groups use the same five iterator destinations.
The same object also reproduces the 308-byte slice at 0x4532720 and
171-byte row at 0x4531d90. The 17 prior comparisons, including the
annotation callee, receive no additional credit.

[census.json](census.json) records every operand, body hash, raw
differences, CIE, CFA program and exception data. [bodies.bin](bodies.bin)
stores the unplaced Oracle once followed by the option. Only PLT32 and
GOTPCREL fields of width four with addend -4 are masked. Each one-bit
operand mutation keeps fixed equality but changes the decoded binding.
A changed first opcode fails fixed comparison. A shortened FDE fails
the frame check. Frame comparisons allow terminal CFA zero padding
and symbolic personality versus 0x5cad7b0. [offline.log](offline.log)
retains negative results. Six iterator bodies are 671 or 675 versus
938 bytes. The outlined tree probe is 96 versus 1,065 at 0x39371d0.
Their bindings are observed, their implementations remain open in this
build. Data placement, residual indirect edges and final linking remain open.

## Clearinghouse parents

[parent.rs](parent.rs) uses the 19 fields of the 0x4504270 visitor
in projection order. The compiler places the four large children
at 0, 96, 328 and 888. The two storage variants at +760 have 24-byte
compact rows. The ordered set at +1224 is dropped before the three
maps at +792, +824 and +856. A block containing a wrapped map and
opaque words preserves size, layout and the potential for unwinding
at each large child. The substitute destructors do not implement
the original children. No code from those helpers is credited here.
Two CGUs produce 478 bytes. With 16 and the default import limit,
three of 45 equal-size peers qualify.

| Parent | Incoming sites | Oracle | Raw | Fixed |
|---|---|---|---:|---:|
| 0x302d8a0 | 0x3279c4d, 0x3279d89 | 0x302c6a0 | 599/679 | 587/587 |
| 0x3f40580 | 0x3f21f0b, 0x407c924 | 0x3f3f360 | 593/679 | 587/587 |
| 0x44e2fc0 | 0x446a7f3 | 0x44e2170 | 593/679 | 587/587 |

The parents share one unplaced body appended at offset 1871.
All 23 operands per copy use the rules above. Requiring the entire
binding sequence separates the three. Each parent calls the Oracle
drop at +35 and on unwind at +575. The [metadata copies](../RE-001-node115-perp-meta-copies/)
supply the first field bindings. The +96 field has independent
[UserStates comparisons](../RE-001-i3929-rust-core-p06-userstates-drop/).
These are separate builds. All six map cleanup copies and the shared
set cleanup at 0x392e0b0 reproduce their prior windows. The two
iterators differ in extent. At 0x39340c0 only 807 of 821 fixed bytes
agree. That failed helper comparison also masks a four-byte PC32
Location reference. Its raw differences are in the gaps array.

## Inventory

Six dependency starts, three source bodies, six ordered binding sets,
5,767 bytes. Zero raw-equal functions, six relocation-qualified.
[inventory.py](inventory.py) replays the prior member edges. Two of
the new starts are table targets of retained ABCI members. The other
copy and the parents have no such edge. On the [map review](../RE-001-node115-map-drop-owners/)
proposal, external unregistered starts fall from 987 to 985. The eight
first-party totals remain 10,040 proposed, 9,795 aligned, 245 outside.
Of the original five unassigned descriptor drops, 0x3d11ee0 at
0x6478440 remains. Next reconstruct its two leading collection drops.

## Reproduce

Linux x86-64, Bash from repository root, Rust 1.95.0, Python 3.12,
Capstone 5.0.7, pyelftools 0.33. Retain the work directory from the
map review including the record-drops graph as out/edges.jsonl.

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=5
p=research/work-items/RE-001-node115-oracle-receiver
b=research/work-items/RE-001-node115-bound-fields
for i in a b; do
    bash research/work-items/RE-001-node115-leaf-receivers/build.sh "$w/leaf-$i" "$w/drop-$i"
    bash research/work-items/RE-001-node115-driver-timing/build.sh "$w/timing-$i" "$w/deps-$i"
    bash "$b/optional.sh" "$w/deps-$i" "$w/optional-$i"
    python3 -B "$b/optional.py" "$w/optional-$i" | diff -u "$b/optional.log" -
    bash "$p/build.sh" "$w/leaf-$i" "$w/oracle-$i"
    python3 -B "$p/check.py" "$w/oracle-$i" "$w/optional-$i" | diff -u "$p/offline.log" -
done
python3 -B "$p/inventory.py" "$w/out/edges.jsonl" | diff -u "$p/inventory.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify reproduce catalogue-check
```

Initial generation appends --write to check.py and --register to
register.py before make catalogue. The six rows go to dep-rust-core-02.

## Registration

0x302d8a0, 0x3f40580, 0x44e2fc0 were registered on main first, in
`research/byte-windows/p06-clearinghouse-drop.json`. That entry stays the single
candidate for each extent. The comparisons here are a second, independent
rebuild and add no registry row (`SUPERSEDED` in register.py).
