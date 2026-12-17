# RE-001 #3929: TLS census ownership validation repair

Component: foundation / native-libraries. Node #115 Linux x86-64 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d5b5674f36e497e62eba497860bcba06577a1536`, the available coordinator/w14
ref when this clean private checkout was branched. No historical Git objects
are needed by replay. Worker 46's changes are limited to the assigned test and
this packet. No implementation, shared tool, registry or prior evidence edits.

## Blocker and evidence

`regression-before.log` retains the actual five-test run: four passed; the
packet verifier failed at census record 310, VA `[0x634fd90,0x634ffca)`.
The sibling interval collector treats every records.json entry as another
byte claim. The only collisions are the two **label corrections** in
RE-002-node115-jemalloc-ctl-names. Those reference existing census IDs
`node115-native-w3-tls-0311` and `node115-native-w3-tls-0312`, not new windows.
The second range is `[0x634ffd0,0x635020a)`. Both are complete 570-byte FDEs.

`focused-evidence.json` retains the exact two original census records, label
corrections, current materialized registry owners, and linked source evidence.
The current owners retain the census source and relocation pointers in their
prior_candidate fields, while the linked source is raw equal to the target.
The original census has the same unlinked source hash for both functions and
explicitly lists both parent and child candidate symbols. The exact historical
example label is derived from those fields, not inferred from Git history.

`registration.txt` is a bounded raw objdump observation at VA `0x634f33c`:
RIP-relative LEAs place `0x634ffd0` in RDX and `0x634fd90` in RSI before the
call at `0x634f351`. This is consistent with the previously established
atfork child/parent callback ordering. Names here rely on the retained linked
source evidence; this packet does not claim independent source reconstruction
or runtime callback behavior. The original FDE parser independently checks
all census extents against the authenticated ELF during replay.

A second defect in the existing checks is that reading only top-level registry
windows omits sharded owners. The new narrow replay materializes the registry,
requires exactly one current owner for every census ID, checks bounds,
attribution, target body hashes and historical source/relocation provenance,
and rejects every other registered overlapping interval. Wave-2 and all other
sibling records remain in the collision set.

## Minimal repair

The assigned test invokes this packet's proof, which supplies a validated
collision set to the unchanged original census verifier for that call only.
No file/path allowlist suppresses overlaps: an overlapping sibling must have
the exact label-only schema, ID, extent, target digest, old/current labels,
candidate symbol, unique linked evidence and actual linked-source/target byte
equality. Otherwise verification raises. The two focused records must also
match the retained snapshots exactly. Changes to either require renewed review;
there is no global registry hash pin or expected-value refresh.

All original source/body hashes, license, lockfile, FDE, TLS relaxation,
mask-cap, count, and attribution checks run unchanged. The original pinned
`census.py --verify` remains a historical collector and still reports this
collision if invoked directly; the supported focused regression runs the
provenance-aware replay. No pre-existing negative evidence was changed.

## Reproduce and controls

From repository root, Python 3.12.3; binutils objdump 2.42 for the saved excerpt:

```
make doctor
make verify
python3 -B tools/run_tests.py tests --only test_native_libs_wave3_tls_census_115.py
python3 -B research/work-items/RE-001-i3929-w14n46-tls-ownership/replay.py
objdump -d -M intel --start-address=0x634f33c --stop-address=0x634f356 artifacts/node/115/hl-node
```

The positive replay checks 362 complete TLS-relaxed FDEs / 735,619 bytes:
119 IE-to-LE sites, 130 GD-to-IE sites, 1,339 GD-to-LE sites. It proves two
label aliases and rejects 1,106 mutations: 20 identity/label/symbol/ownership/
hash/body mutations plus full-span, first-byte and last-byte foreign overlaps
for each of 362 records. Adjacent half-open intervals are accepted. Existing
real-record wrong-register, missing-relaxation and missing-paired-relocation
negative controls also continue to pass in the focused test.

Only static reads and offline Python validation ran. No captured executable,
service, network, signing, source builds or public messages were used.
`doctor.log` records analysis readiness but **not** exact rebuild readiness.
Full suite is delegated to the coordinator per assignment; not duplicated here.

## Limits and next step

This repairs validation drift, adds zero windows/bytes and changes no acceptance
gate. No node integration, whole-ELF equivalence, runtime, source-license closure
or complete native-library reconstruction claim is made. Current linked bytes
are re-read and compared, but this task does not rebuild that licensed source
or re-prove the complete linker/helper/data closure. Future ownership or label
changes must supply corresponding focused evidence; genuine collisions remain
failures. Next step is coordinator full-regression integration of this narrow
repair with the other assigned fixes.

## Repository validation result

Final `make verify` passed (10,842 manifests / 79,519 entries). The extra
`make catalogue-check` failed: `research/catalogue/byte-coverage.json` is stale.
Its complete output is retained in `catalogue-check.log`. This task changes no
registry or generated catalogue; regenerating those shared files is outside
the authorized repair scope. This failure is not suppressed or claimed fixed.
