# RE-012 #3921 · How does delegations select a user's validator rows?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1ea4c907f5. Linked ELF virtual addresses, exclusive ends.
Static analysis and independent Rust compilation only.

## Evidence

The [precision and ordering study](../RE-012-i11361-delegations/)
traced request 26 and tested a synthetic ledger. This packet compares
the compiled reader and binds both user lookup specializations.
[census.py](census.py) checks the vtable at 0x6442be0, the poll
at 0x297a330, the wrapper at 0x29d17a0 and both paths through
0x2a37dc0. Calls at 0x2a37f05 and 0x2a380a5 reach the same reader.

At 0x2b7c2bf the reader checks the native token tag at state +128.
A missing token branches to 0x2b7c405, returning an empty vector
with pointer 8. Otherwise the index comes from +136. The map at
+0x19e8 selects tree lookup at 0x2b7c30f or ring binary search
at 0x2b7c391. Both use 20-byte keys and the memcmp import at
0x64dfb50. An empty tree, a miss or an out-of-range ring index
returns the same empty vector. A hit in the ring selects the value
at +24 in a 56-byte entry after wrapping the head-relative index.

The inner map's empty, contiguous and split ring paths set up
48-byte strides. Its tree path supplies a root and height. The
reader passes that iterator with references to the index and state
at 0x2b7c496. No state write or I/O was observed in this reader.
The two map types and field names in [rows.rs](rows.rs) are inferred.
Unobserved fields remain opaque. The hybrid iterator adapts the MIT
[position bounds probe](../RE-012-info-position-bounds-115/).

## Implementation and comparison

| Function | Raw equal | RELA fields | Placed equal |
|---|---:|---:|---:|
| 0x2b7c2b0..0x2b7c4ab reader | 496/507 | 3 | 507/507 |
| 0x35bdfb0 user tree search | 239/243 | 1 | 243/243 |
| 0x4551930 user ring search | 435/455 | 5 | 455/455 |
| 0x23876e0 validator tree next | 522/538 | 4 | 538/538 |
| 0x231e050 vector reserve | 130/142 | 3 | 142/142 |
| 0x231dc90 allocation growth | 217/233 | 4 | 233/233 |

Only the reader is registered. [bodies.bin](bodies.bin) retains its
unlinked bytes. [census.json](census.json) contains raw comparisons,
ELF records, fields and negative builds. The reader has a unique
match among 51 single-start FDEs of the same size outside the
three PLT32 fields. All comparisons use the observed destination
or slot minus four minus field VA for each four-byte PC32, PLT32
or GOTPCREL relocation. No other mask. One-byte destination shifts,
first-opcode flips and reader guard and stride mutations fail.
Substituting index zero for a missing token gives a 492-byte reader.
Default ThinLTO import limits inline tree search and give 636 bytes.
The selected import limit of 55 is a probe parameter. The original
build flags remain unknown.

Reader CFI agrees with no LSDA. Validator tree next has four extra
trailing zero CFI bytes, matching LSDA sites and identical panic
location records and paths. The other four helper CFIs agree.
The shared helpers receive no new credit.

## Remaining gaps

The collector at 0x23646e0 has 1,484 bytes. The compiled candidate
has 1,494. It uses different stack slots, schedules division before
the reserve call and moves allocation failure after the epilogue.
Both complete bodies and the unlinked ELF RELA section are preserved
without an aligned score. The latter keeps the actual symbol indices.
Two anonymous data symbols change names across build roots even with
source path remapping. Their three references in the unmatched
collector retain identical raw RELA bytes. This does not affect any
placed comparison. The two
tree advances and reserve call in the target are checked independently.
The 256-entry unit table matches all 2,048 bytes at 0x7cab68, including
the recurrence rounding at index 25. The collector's token lookup
panic location at 0x64768d8 names l1/src/spot_meta.rs and differs
from the probe. Next isolate the first-row temporary lifetime and
division order across reserve. Outer timing, allocator internals,
linked unwind identity and complete state layout remain open.
No gate change.

## Reproduce

Run at the repository root with cached dependencies and fresh
work directories. [build.sh](build.sh) uses two existing locked
manifests, Chrono 0.4.38, rustc 1.95.0, opt-level 3, checked overflow,
seven rlib and five ThinLTO staticlib codegen units. [offline.log](offline.log)
records tool versions and hashes for the two builds.

```sh
set -eu
p=research/work-items/RE-012-info-delegations-reader-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i34L work/i34N; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i34L/rows.sha256 work/i34N/rows.sha256
```
