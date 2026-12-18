# RE-001 #3929: wave-6 repeated-peer validation blocker

Component: foundation / vendored serde_json. Worker 30, node #115 only.
Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d5b5674f36e497e62eba497860bcba06577a1536` (available coordinator/w14).
All commands ran inside the authorized Linux checkout through `./run`.
Static parsing only; no captured executable, service, or network operation.

## Blocker and minimal fix

The requested five-test regression fails its peer-overlap assertion at
0x2eabf70. The frozen census verifier and four other tests pass (before.log).
The original peer scanner recognizes the `comparison` record schema but not
this later experiment's `basis/source_offset/relocations` schema. Its records
include already-owned matches, not just its eight newly registered windows.

Two exact wave-6 extents occur in that peer experiment:
0x2eabf70..0x2eac0a2 and 0x2eac0b0..0x2eac1e2, each 306 bytes.
Both contain the identical original compiled source body with SHA-256
11032ff438252777dfe349760053743e19db88238c1682873be42671d1008e92.
These are observations, not inferred equivalence from symbol names.
Focused records, current owner records, target hex and file offsets are retained
in focused-evidence.json. No historical Git object is required.

The test now invokes this packet's narrow peer scanner. It retains the existing
peer rules and only recognizes additional duplicate experiments after checking:
exact complete .text FDE, authenticated target, actual identical source bytes,
source hashes, identical relocation records, actual target hashes and qualified
comparison, and current wave-6 ownership (including an explicit retained prior
candidate when the registered source has been placed). All other intervals
remain conflicts. Non-wave-6 registry overlaps and coverage checks are unchanged.
No address or packet-name exception is used by the recognition predicate.
No frozen census, shared tool, registry, implementation, or progress file changes.
This proof is necessary because the original scanner cannot distinguish these
records from competing coverage; merely removing the overlap check is invalid.

## Reproduce and evidence

From repository root:

```
make doctor verify
python3 -B tools/run_tests.py tests --only test_rust_vendor_wave6_census_115.py
python3 -B research/work-items/RE-001-i3929-w14n30-wave6-peer-replay/replay.py
make verify
git diff --check
```

Python 3.12.3; existing repository ELF/FDE parsers and relocation comparator;
Linux x86-64, binutils 2.42. Tool details and initial successful verification
are in doctor-verify.log. Existing ignored work/index was present; the replay
parses FDEs directly from the authenticated ELF, not that cache. No rebuild is
needed: this validates stored licensed-source rebuild experiments against the
same target. Source-build provenance remains with their original packets.

The replay scans current records/census peers and current registry ownership.
It rejects mutated bounds, source digest/offset/bytes, relocation list, target
identity/bytes, competing ID, missing ownership and wrong owner target digest.
It separately demonstrates that adding a competing registry interval still
fails the overlap gate. Test totals and byte totals remain 240 / 145,845.
Relocation operand normalization is unchanged and must match the original
per-body records exactly; no additional mask is introduced.

## Limits and next question

This resolves a validation blocker, not new implementation coverage. No gate
advances. Existing TLS and unmasked-byte negative controls remain in the test.
Call-target, data, relocation provenance, compiler reproducibility and whole-node
identity gaps are not closed by recognizing repeated source bodies. The source
symbol suggests serde_json collect_str; the duplicate decision does not infer
crate version or semantic identity from that symbol. Full regression is reserved
for the coordinator. Next: coordinator reruns the full suite with this bounded
fix; future distinct peers or changed ownership must still fail unless proved.

## Validation results

The final focused regression passes all five tests (after.log). Replay checks
240 wave-6 windows, recognizes exactly two repeated peer experiments, rejects
22 mutations and demonstrates two competing-registry overlap failures
(replay.log). Initial make doctor/verify passed. No full suite or target
execution was performed. No additional implementation bytes are claimed.

Final make verify also passed (verify.log): artifact signatures, imported
source pins and 10,842 evidence manifests. Final log additions were hashed
and the complete manifest was checked again before commit. git diff --check
passed. Full-scope acceptance gates are unchanged.
