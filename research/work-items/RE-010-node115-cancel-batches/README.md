# RE-010 #3924 · Cancellation batches for numeric and client IDs

Component action-dispatch. Reference 99ca2fd252. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the two cancellation variants share one result collector in each
dispatch path despite using different request layouts? Static ELF VAs,
end exclusive. No captured binary or release object was executed.

## Evidence

| Variant and path | Entry call sites | Batch FDE | Conversion | Results | Raw equal |
|---|---|---|---|---|---|
| Numeric central | 0x2608dfb, 0x2c0f244 | 0x2c2c470..0x2c2c5bb | 0x231c580 | 0x231d1c0 | 312/331 |
| Numeric recording | 0x5208440 | 0x55687e0..0x556892b | 0x5b2fa90 | 0x5b31ea0 | 316/331 |
| Numeric timed | 0x5208600 | 0x5568930..0x5568a7b | 0x5b2fa90 | 0x5b320d0 | 316/331 |
| Client central | 0x250f280, 0x2c2019d | 0x2c2f7d0..0x2c2f927 | 0x231aec0 | 0x231d1c0 | 323/343 |
| Client recording | 0x51331da | 0x556f2c0..0x556f417 | 0x5b31050 | 0x5b31ea0 | 328/343 |
| Client timed | 0x513303a | 0x556f420..0x556f577 | 0x5b31050 | 0x5b320d0 | 329/343 |

The eight E8 sites come from the [entry inventory](../RE-010-node115-action-dispatch-scope/scope.tsv)
roles and focused caller disassembly. See also the [batch wrappers](../RE-010-node115-batch-handlers/README.md),
[numeric conversion](../RE-010-node115-cancel-oid-conversion/README.md) and
[client collection](../RE-006-i3915-client-batch-collect/README.md).
[census.json](census.json) records the actual calls, parent and helper
extents and hashes, target hex, CIE and CFA, source offsets, relocation
symbols and raw difference positions. [bodies.bin](bodies.bin) holds
unplaced compiler bytes once per distinct body.

In numeric/client order, the unsigned comparison at +0x21/+0x1e takes
the accepted path below 10001. Rejection releases nonzero capacity
at 16/20 bytes per row, stores the length at output +24 and returns
tag 0x158. On success the first collection produces 32-byte rows.
The byte at action +24 is loaded after conversion. The converted
count is added with saturation to a qword at +0xb50 (+0x16c0 in
recording). Two CMOVAE instructions surround the stack store of
2/3. A true first predicate skips the second. Either true copies
12 bytes from +0x60 to +0x4288 (+0x4df8 in recording). The second
collection receives the rows, state and references to the tag, key
and flag. It writes at output +8. Normal return sets 0x1a2 without
testing individual outcomes. The business meaning of the counter,
copied fields and predicates is unresolved.

## Implementation and comparison

[batch.rs](batch.rs) uses the repository's MIT row and optional-error
projections from RE-006-i3915-client-batch-collect, adapted to both
ID types. Names, exact enum definitions and non-unwinding predicate
ABI are inferences. An early numeric probe with a direct check and
opaque collector calls emitted 324 bytes. The guard now returns the
owning iterator. A separate module collects individual outcomes after
the counter update, allowing ThinLTO to produce the shared tag epilogue.
An overflowing addition with a saturating fallback reproduces the two
conditional moves. The success hint with 51/49 weights is a layout
choice, with no inference about original flags or branch frequency.

Four distinct compiler bodies (1,348 bytes) cover six disjoint FDEs.
Central and timed share source bytes per ID type. Zero raw-equal,
six relocation-qualified, zero unmatched over these six. Raw
1,924/2,022 and outside fields 1,902/1,902. Only the five four-byte
ELF RELA fields per function are excluded. In decimal order they are
55/56 (GOTPCREL sized release), 116/128 (PLT32 conversion), 181/193
and 194/206 (GOTPCREL predicates), 300/312 (PLT32 results). All
addends are -4. The three slots resolve via RELATIVE relocations
0x64df4a0 → 0x635de30, 0x64e5ae8 → 0x421a520 and
0x64e6a80 → 0x421a3c0. Both SpecFromIterNested symbol definitions
are located in the build, and target destinations checked separately.
CIE and CFA match under tools/unwind_compare_115.py, with no
personality or LSDA. No other data or vtable references observed
within the six bodies.

No credit for callees. This build emits 327/367-byte converters
(target central 300/360 and upper 319/340) and 281-byte collectors
(target central 287 and upper 281). Same size alone gives no match.
Predicates and the per-item operation are external boundaries. No
linked placement, caller equivalence, order effects, runtime behavior,
whole ELF or gate claim. Next isolate the central collector at
0x231d1c0 shared by both actions.

## Reproduce

Run from the repository root on Linux x86-64 with the locked offline
action-dispatch harness dependencies. The verifier captures the lock
digest and exact rustc flags. [offline.log](offline.log) reports tool
versions and comparison output. Use --write for initial capture only.
Two fresh object builds per configuration must agree. Archive replay
permits different Rust hash suffixes while checking helper code hashes.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-cancel-batches
mkdir -p work/i76
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
for flags in "" "--cfg client" "--cfg recording" "--cfg client --cfg recording"; do
  rustc +1.95.0 --edition 2021 $flags --test "$p/batch.rs" -o work/i76/unit
  work/i76/unit
done
python3 -B -m unittest tests.test_re010_cancel_routing_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Changing <= 10000 to < 10000 changes only byte +36/+33 outside
fields. The verifier rejects 2,074 single-bit mutations across the
batch bytes, incoming calls and CIE/CFA samples. Twelve synthetic
Rust tests across four configurations check layouts, 0/1/2 and
9999..10002 counts, overflow, short circuit, copied state, ID order,
tag and individual failure inside an accepted batch.
