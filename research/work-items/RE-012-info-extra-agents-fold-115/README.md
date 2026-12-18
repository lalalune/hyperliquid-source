# RE-012 #3921 · How does extraAgents materialize each response row?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 27138b4347. Addresses are ELF VAs with exclusive ends. This is
an independent MIT Rust projection and static object comparison.
No captured code ran.

## Evidence

The [earlier extraAgents packet](../RE-012-i3921-info-api-reference-placements/extra-agents/)
ties request 17 to the reader and tests dates against its interpreted
normal path. [census.py](census.py) rechecks the vtable at 0x6442d40
loaded at 0x297ead2, its drop and poll relocations, the call through
+24 and both timing paths. The poll at 0x2979cb0 reaches 0x29c6b90
then 0x2a4f580. Both calls at 0x2a4f6d1 and 0x2a4f80c reach 0x2b7c650.
The reader calls 0x4716a30 on the map at +0x46a8. A miss returns an
empty vector. A hit passes the source pointer, end and destination
length guard to 0x294a930 at 0x2b7c71c.

At 0x294a94b equal pointers skip the entire loop. The output length
is committed at 0x294ab01. At 0x294aa60 the name length selects a
dangling pointer of 1 for empty names or allocation and memcpy. Both
paths test the date word at input +24. Zero sets the output option
tag to zero. Otherwise the signed year and ordinal feed a Gregorian
day calculation. Year zero and earlier use 400-year cycles. Seconds
are scaled by 1000 and unsigned nanoseconds divided by 1000000.
The conditional move at 0x294aa0e clamps nonpositive results to zero
with the option still present. The loop copies the 20-byte address
from +36 to +40 and advances 56 input and 64 output bytes. On name
allocation failure the landing pad at 0x294ab28 commits the count
of initialized rows before resuming unwind. The reader's cleanup at
0x2b7c749 calls 0x23124e0.

## Implementation and comparison

[rows.rs](rows.rs) uses Chrono 0.4.38, IndexMap 2.10.0 and the existing
Jemalloc probe. A separate conversion from a borrowed record and a
by-value timestamp function reproduce the complete specialized Map
fold. Its projection is specific to this response. Original type names,
the rest of the reader and dependency graph remain inferred.

| FDE | Raw equal | Fields | Placed equal |
|---|---:|---:|---:|
| 0x294a930..0x294ab3d | 509/525 | 4 | 525/525 |
| 0x23124e0..0x2312558 | 112/120 | 2 | 120/120 |

Only the fold is new. The vector destructor already has dependency
credit. [bodies.bin](bodies.bin) holds the unlinked fold. Both builds
agree on all twelve object hashes. [census.json](census.json) preserves
the raw, target and placed bodies, symbols, relocations, frame data
and negative comparisons. Among 62 same-size single-start FDEs only
this fold agrees outside the four 4-byte RELA fields. Placement uses
the verified GOT slot or PLT destination minus four minus field VA.
The three GOTPCREL fields select malloc, memcpy and the allocation
error handler. The PLT32 field selects _Unwind_Resume. No direct
data or vtable relocations occur inside the fold. LSDA site bytes
match. With three rlib codegen units the fold object CFI has four
additional trailing zeros. With 16 units the same fold bytes and
relocations reproduce the exact CFI and LSDA site bytes. This second
build outlines a 265-byte Vec collector from a 77-byte reader.
Neither caller shape matches the node. Count the fold once.
Destructor CFI agrees and it has no LSDA sites.

One-byte shifts of every destination, an opcode flip, and mutations of
the date test, clamp and both strides fail. Inlining the timestamp
expression in the source still yields 525 bytes but leaves 93 placed
differences. No other bytes are masked.

In the three-unit build the reader is 276 versus 262 bytes. Its allocation check and
failure block differ. IndexMap get is 746 versus 205 bytes in this build.
The [separate lookup comparison](../RE-002-node115-indexmap-vector-reads-link/)
does not close that gap in this object. Next isolate allocation error
block placement and the hash and table helper boundaries. No linked
unwind, whole-component identity, live API or gate claim.

## Reproduce

From the repository root with cached dependencies and fresh output
paths. [build.sh](build.sh) uses two existing locked manifests,
rustc 1.95.0, opt-level 3, checked overflow, three or 16 rlib and five
ThinLTO staticlib codegen units. [offline.log](offline.log) records
tool versions, object manifest hashes and replay results.

```sh
set -eu
p=research/work-items/RE-012-info-extra-agents-fold-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i31C work/i31D; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i31C/rows.sha256 work/i31D/rows.sha256
```
