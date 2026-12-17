# RE-001 · Linux x86-64 node #115 integration evidence

Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This cross-component check covers the independent source build and the
compared code at each recorded revision. See [Linux reproduction
instructions](linux/README.md) and the [sanitized test logs](linux/offline-logs.tgz).
Only reconstructed programs and offline test probes ran.

## Evidence

Change types: non-ui

Proof of change: At `0ab076917e40e223826376daaf79b4df8e6b8a5b` the
independent release executable reproduced in two clean target directories
with identical SHA-256
`1d8aaa8f7dd6a6826342f36a28b4e1b1c8cda787d069d57155f79cf39c1034e0`.
Its file size is 1,289,568 bytes. Node #115 is 105,896,032 bytes.
This tests source-build reproducibility only. The [compiler warning](linux/release-warning.log)
and [failed controls](linux/failures.log) remain in the packet.
[Build results](linux/build-results.log) include 3,050 passing Rust test
invocations. All 78 cited Python tests pass on Linux. Five manifests
lack an effective lock and 30 builds define no tests.

The [evidence review](../RE-001-node115-progress-review-2026-12-13/README.md)
credits nine complete build gates and the constants mapping gate. It is
the basis for the conservative 10/102 estimate, including the nine
additional delivery requirements and whole-ELF comparison. Each module
has four equally weighted gates. A passing subset, a byte match and
a commit each earn no automatic gate credit. Identity, integrated peer
replay and full coverage of the node remain open.

## Reproduce each snapshot

Use the exact `source` revision in each [hourly record](hourly/).
In a matching checkout with pinned submodules and the authenticated
artifacts, run `make doctor verify catalogue-check`. This recomputes
the byte comparisons from the registry, including hashes and every
mask. Compare the `totals`, `targets`, `components` and `dependencies`
objects of `research/catalogue/byte-coverage.json` with `coverage` in
the snapshot. Only equal-length aligned windows count. The denominator
for code is the full ELF `.text` size. Module byte counts exclude
dependencies and have no known full-component denominator. Deltas
use the `baseline` revision in the same record. The Linux test totals
are pinned separately. Commit counts record publication activity only.
The `changes_since_previous` object uses the preceding snapshot as the
comparison point. The last two TSV columns use this same interval.
The [five-lockfile replay](lock-replay/README.md) addresses the original
unlocked manifests. The [registry replay](registry-11149/README.md)
documents the selection and compiler comparisons for 103 additional
equal-length records, including four previously unequal extents.

| UTC | Revision | Supported milestones | Compared code bytes | Raw-equal code bytes | First-party bytes compared | Per module |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| 2026-12-17 03:05 UTC | [`32a7970cd`](hourly/20261217-0305/snapshot.json) | 10 / 102 (9.80%) | 30,220,811 | 29,757,141 | 1,863,751 | [TSV](hourly/20261217-0305/modules.tsv) |
| 2026-12-17 04:05 UTC | [`357d1decb`](hourly/20261217-0405/snapshot.json) | 10 / 102 (9.80%) | 30,433,948 | 29,946,591 | 2,070,174 | [TSV](hourly/20261217-0405/modules.tsv) |
