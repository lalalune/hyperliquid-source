# RE-001 #3929 · Clearinghouse Oracle MessagePack writers

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference 9cff7675d4. Can one nine-field writer explain
both unassigned S3 rows and the nested mid-to-spot tracker?

## Evidence

The two parents load oracle at ELF VA 0x93e7cc. From 0x5aec1f0 the
load at 0x5aec4f4 precedes a call at 0x5aec51f to 0x5180290. From
0x5aec940 the load at 0x5aecbf5 precedes a call at 0x5aecc22 to
0x5180a30. [check.py](check.py) verifies both paths from FDE entries.
The latter writer passes 9 at 0x5180a5e and 0x5180a94. In named mode
the first keys are pxs2, err_dur_guard and ror. The input offsets are
0, 400 and 24. The ror edge continues to the [reference price
path](../RE-001-node115-stream-latest/).

At 0x5180b93, after msoe, the writer addresses the 25-byte name
MidToSpotOracleEmaTracker and passes length 2. The inner e at +176
calls 0x4daa5c0. The g at +208 reaches 0x4d9ca80, also used for
err_dur_guard. The outer writer resumes with lmpe at +240, then psro,
pmpo, pmep and mpcg at 32-byte intervals through +368. The last four
go through 0x520cb30, 0x520bd40 twice, and 0x520d3d0. The first
and last helpers reference psro and mpcg at 0x45a048 and 0x45a06c.
The owned writer's counterparts embed those four-byte keys in stores
at 0x520a70c and 0x520bbdc. These offsets and order agree with the
[independent sequence reader](../RE-007-risk-oracle-sequence/).

## Reproduction and limits

[replies.rs](replies.rs) models the observed order and uses the existing
[map probe](../RE-009-i3923-risk-oracle-mpcg-l1map-115/probe/base_l1map/src/lib.rs).
The array types inside ReferenceOracle stand in for storage layouts.
Inner key and value semantics, original names, module boundaries and
optimization attributes remain inferred. The dynamic root keeps the
nested struct parameters available across codegen units. In the same
module as the writer, the compiler dropped the unused name argument
and produced 1188 and 882 bytes. Moving the helper to a separate
module retained that argument and reproduced both extents.

| ELF VA range | Inferred sink | Bytes | Raw equal | RELA fields | Equal outside RELA | CFI rows |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [0x5180290,0x5180740) | Owned Vec | 1200 | 1101 | 29 | 1084 | 16 |
| [0x5180a30,0x5180dae) | Fallible writer | 894 | 789 | 30 | 774 | 14 |

Two builds agree on [unlinked bytes](objects.bin) and [records](records.json)
after removing compiler symbol disambiguators only. All four-byte
RELA fields are checked against expected destinations and object
references. No LSDA. Relative CFI rows agree. All 2094 single-byte
low-bit changes and both one-byte truncations fail comparison.

The [offline log](offline.log) lists source length, target length and
mismatches outside object fields for each direct callee. Thirteen
callees including both nested starts and the six final field helpers
agree on fixed bytes. Nine have different lengths and 0x4d9cfe0
differs at 77 fixed bytes. Callee field destinations, their data,
unwind records, and final placement remain open. No helper credit or
gate change. Next check the two guard time fields and the call to
0x5307510 at 0x4d9cb6b.

Run from the root on Linux AMD64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0. [build.sh](build.sh)
uses the offline locked RE-006 TWAP harness. Only static ELF reads.

```sh
p=research/work-items/RE-001-node115-oracle-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/o64a work/o64b; do
  python3 "$p"/check.py --check "$out" > "$out.log"
  diff -u "$p"/offline.log "$out.log"
done
objdump -d -Mintel --start-address=0x5180290 --stop-address=0x5180740 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5180a30 --stop-address=0x5180dae artifacts/node/115/hl-node
```
