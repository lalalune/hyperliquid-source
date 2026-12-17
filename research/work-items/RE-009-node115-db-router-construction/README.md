# RE-009 • Database return layout and cleanup edges

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The assembly observations extend [shard selection](../RE-009-node115-db-shard-guards/README.md).
All six 1,056-byte bodies refer to db/src/db_hub.rs line 51 column 18.

## Observations

The six bodies differ only in 37 signed PC-relative operands per body.
The verifier checks each destination independently and compares all other
bytes of the six target bodies. This is a target-to-target comparison.
The separate Rust comparison uses only object-file relocations.

At 0x3d4c7fa the unsigned cutoff is 20. In the lower group an empty tree
is constructed, and in the upper group the discriminant at +0 is clear.
The prefix allocation at 0x3d4c8a9 is two bytes. The handle lookup reads
the tree at +0x18 in the hub, descends via +0x70 child pointers and increments
the selected reference count at 0x3d4c949. A missing entry goes to the
index panic at 0x3d4cb55. The stores from 0x3d4ca5f assemble the result.

| Return offset | Bytes | Interpretation |
| --- | ---: | --- |
| 0 | 32 | Optional tree |
| 32 | 40 | Prefix vector, shared shard handle and kind byte |
| 72 | 176 | Optional hourly writer, absent when the leading word is INT64_MIN |

The writer path flows through `{cham_dir}/data/dhs/{kind:?}`, a daily
path and then `{root}/hourly/{YYYYMMDD}/{hour}`. The daily constructor
checks for exterior slashes. The hourly conversion sets +0xa8 and stores
the hour at +0xa9. The router leaves the +0xaa flush flag clear.
See the [writer and date evidence](../RE-008-abci-step-observer-record-115/README.md)
and [flush period](../RE-008-abci-step-observer-flush-115/README.md).

## Cleanup layout

The call at router +0x3e2 releases the prefix vector, decrements the shared
handle count and dispatches the last-owner path via 0x64e20f0 to 0x1697b60.
The call at +0x40d identifies the optional tree destructor. The node size
and count offset distinguish four entry widths. With eleven records per
leaf, the count displacement equals 10 plus eleven times the stride.
Internal nodes have another 96 bytes for twelve pointers.

| Router | Table cleanup | Tree cleanup | Leaf bytes | Count offset | Stride |
| --- | --- | --- | ---: | ---: | ---: |
| 0x3d4c7c0 | 0x3d545e0 | 0x3934540 | 544 | 538 | 48 |
| 0x3d4cbe0 | 0x3d545e0 | 0x392e6b0 | 408 | 406 | 36 |
| 0x3d4d000 | 0x3d545e0 | 0x392dd50 | 808 | 802 | 72 |
| 0x57c58d0 | 0x57d79d0 | 0x524a160 | 544 | 538 | 48 |
| 0x57c5cf0 | 0x57d79d0 | 0x5246b60 | 368 | 362 | 32 |
| 0x57c6110 | 0x57d79d0 | 0x524a160 | 544 | 538 | 48 |

These are in-memory layout constraints. The array witnesses in router.rs
use four u32 key words and varying value widths. Other splits also produced
matches for individual trees. The key/value split and types remain unknown.

## Results and gaps

[The current records](records.json) preserve full FDE bytes, source symbols,
offsets into rebuilt.hex, hashes and relocations. Both 50-byte table drops
match with 86 of 100 bytes equal raw. Only four-byte compiler PC32 and
GOTPCREL fields with addend -4 are masked. The verifier resolves the
cleanup GOT entries and checks the btree/navigate.rs:600:48 locations.

The [initial captures](initial/records.json) and [initial log](initial/validation.txt)
also had five matching 849-byte tree drops. Two subsequent release builds
produced identical comparison records with 14 non-relocation differences
per tree. At offsets 67 and 500 the two adjacent register moves occur in
the opposite order. The cause of this code generation change remains open.
All five rebuilt trees are recorded as mismatches. Four registrations
from this packet have been withdrawn. The separate 0x5246b60 registration
is independent. This packet now adds only two dependency bodies and
100 bytes. No first-party credit or gate change is claimed here.

The six rebuilt routers are 967 bytes each versus 1,056. They use a lookup
table where the target tests bits and reserve different stack space. The
daily and hourly writer projections measure 1,106 versus 874 and 809 versus
883 bytes. No shared mask is used for unequal bodies. The fixture models
the first registration in each namespace and path construction, using UTC
and a synthetic home. Duplicate daily registration fallback, time conversion
identity, native file handles, descriptor creation, actual RocksDB objects,
the last-owner callee, unwinding and linked layout remain outside this
comparison.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0 ThinLTO, Python 3.14.10.
Run from the repository root with dependencies cached.

```sh
r=research/work-items/RE-009-node115-db-router-construction
bash "$r/check.sh"
(cd "$r" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Six isolated synthetic configuration profiles exercise all
29 kinds for all four tree widths (696 constructions), checking field offsets,
shard ownership, reference counts, prefixes, tree presence and writer paths.
Checks detected all 222 mutated displacements, 12 changed cleanup call
opcodes and seven changed cleanup entry bytes.

Runtime logs: [Offline fixture and object comparisons](validation.txt).
Only the independently built Rust fixture executes.
