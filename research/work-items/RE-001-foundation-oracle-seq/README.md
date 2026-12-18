# RE-001 #3906 · Sequence form of reference oracle scalar maps

Foundation, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference dd2f2e06a8 and the companion [map packet](../RE-001-foundation-oracle-scalar/).
Does Serde's tuple sequence form reach the same key and value readers
as the Content map form? Both new windows are vendored-crates dependencies.
All addresses are virtual, with exclusive ends. Static analysis only.

## Observations

| SeqDeserializer next_element_seed | Error | Caller / call | Raw | Outside fields | LSDA |
|---|---|---|---:|---:|---:|
| 0x21e70d0–0x21e73f7 | JSON | 0x27f9290 / 0x27f934b | 732/807 | 727/727 | 76 |
| 0x21ea740–0x21eab3f | MessagePack | 0x28125e0 / 0x281269b | 946/1023 | 943/943 | 76 |

The callers compare against 18,724 at +38 and multiply by 56 at
+64. They call 0x2da6f50 at 0x27f944a and 0x28127a0 respectively.
These are the same allocation bound (floor of 1 MiB / 56), stride
and builder as for the map form. No caller windows are added.

| Sequence key and value calls | Destinations also used by map entry | Map entry |
|---|---|---|
| 0x21e720b, 0x21e7277 | 0x2001d60, 0x2062270 | 0x21e6e40 |
| 0x21ea8a7, 0x21ea927 | 0x1ff8980, 0x2100f20 | 0x21e6a90 |

Both the object symbols and the linked destinations agree between
each pair of forms. The checked vtables at 0x64272e8 and 0x642c100
have null drop slots, size/alignment 0/1 and 8/8 respectively.
The method relocations at +24 resolve to 0x26a13d0 and 0x5c4ef80.
Their 25- and 82-byte bodies agree outside relocation fields with
the tuple visitor and ExpectedInSeq formatters. The overflow
Location at 0x642c1c8 has the same src/private/de.rs suffix and
line 1575, column 21 as the object. Path lengths are 61 and 81.

## Interpretation and controls

The compiled model reads a pair of ReferenceOracleScalar and
UnvalidatedReferenceOracleConfigChange through Serde 1.0.229.
The same seed identities, row width and builder support this
interpretation. Type names come from the independent model.
[Checker](census.py) and [raw output](offline.log) cover both
FDEs, their CFI instructions and LSDA bytes. Two eight-unit builds
give identical relevant objects. Six units preserve these two
function bodies even though the map visitors change.

Only the 20 four-byte relocation operands per body are excluded
from the byte count. The checker verifies all 40 destinations.
A layout-only comparison admits 0x3b7be70 for JSON and
0x3b7fc90 and 0x57b6410 for MessagePack. All three use different
key and value targets. Substituting either call alone passes the
masked comparison and fails the destination check. Shifts by one,
length changes of one byte and all 14,640 single-bit flips fail.
The alternate bodies and helpers receive no credit.

The key, invalid type, invalid length, Content drop and iterator drop
helpers agree outside their fields. In the original model the value readers differ
in extent (3,842 vs 3,743 at 0x2062270 and 5,044 vs 4,924 at
0x2100f20).

## Independent value reader control

A [second Rust model](src/lib.rs) uses Units(u64) for n and
Unvalidated<DecimalString> for r, removes explicit default
attributes and uses only the four map roots. See the earlier
[request model](../RE-002-node115-deps-wave-requests/src/vote.rs).
Two six-unit builds yielded identical unit 1 objects. In this unit,
[control.py](control.py) finds all four map and sequence seeds by
their compiled hashes. Each value relocation names a definition
in that same object. The linked call and the corresponding entry
in the existing dependency evidence agree as follows.

| Value FDE | Prior comparison | Raw | Outside fields | LSDA |
|---|---|---:|---:|---:|
| 0x2062270 | [requests](../RE-002-node115-deps-wave-requests/) | 3,413/3,743 | 3,387/3,387 | 176 |
| 0x2100f20 | [operations](../RE-002-node115-deps-wave-operations/) | 4,517/4,924 | 4,492/4,492 | 180 |

The [control output](control.log) includes the two complete source
hashes, operand checks, CFI and LSDA for all six functions. No
previous window is registered again. The second model changes
several inputs together, so this does not identify a unique type
or compiler decision. The enclosing JSON and Content map visitors
in the second build have different extents. The first build remains
the comparison for those visitors. GOT
and PLT checks do not prove allocator, panic or personality identity.
Recursive relocations, full data and final link identity remain open.
No acceptance gate change.

## Reproduction

Use Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU binutils
and rustc 1.95.0 with the pinned cached dependencies. Run the
[companion build](../RE-001-foundation-oracle-scalar/README.md#reproduce)
through the six-unit build from the repository root, then run

```sh
set -eu
d=research/work-items/RE-001-foundation-oracle-seq
python3 -B "$d/census.py" work/scalar27a work/scalar27c work/scalar27neg >work/seq-replay.log
cmp "$d/offline.log" work/seq-replay.log
mkdir -p work/pk27
for out in work/pk27/o6 work/pk27b; do
  taskset -c 0-4 bash "$d/build.sh" "$out" work/rows15a 6
done
python3 -B "$d/control.py" work/pk27/o6 work/pk27b >work/seq-control.log
cmp "$d/control.log" work/seq-control.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x21e70d0 --stop-address=0x21e73f7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x21ea740 --stop-address=0x21eab3f artifacts/node/115/hl-node
```

Append --write to the census command to regenerate census.json and
bodies.bin. Register once with `python3 -B "$d/register.py"`, then
run `make catalogue`.
