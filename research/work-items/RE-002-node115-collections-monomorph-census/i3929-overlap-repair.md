# RE-001 / RE-002 #3929: replay two existing collections windows

## Scope and reproduced blocker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `ca525dd2bdd1548890075e17cafe9bb93f36adc2`, fetched origin/main.
Static inspection in the authorized Boat checkout `/home/user/jobs/2`.
Python 3.12.3, GNU binutils 2.42; rustc 1.95.0 available; no compilation requested.
No captured code or compiler harness execution, or new build.

The assigned scoped suite reproduced the reported validation failure before
editing: 10 tests, nine passing, one error, exit 1 (76.677 seconds):

```
SystemExit: Window node115-coll-w12-2ef3770 (0x2ef3770..0x2ef37fe) overlaps occupied windows
```

A complete occupied-interval scan identified exactly two census windows:
`0x2ef3770..0x2ef37fe` and `0x43bbcd0..0x43bbd34` (original ELF VAs).
The existing scan could not distinguish a frozen registry-helper reference
and a new instruction-list export format from additional source claims.
The shared classifiers and other packets are outside this repair's scope.

## Target-backed observations

The original census remains pinned at SHA-256
`5b2ec6bb0c153c0be89767b206958a0a217da71a18e18792f6ef63873936ac4b`.
Its bodies, observations, masks, counts and historical results are unchanged.

| Window | Original compiler section SHA-256 | Original raw bytes | Linked/target SHA-256 |
| --- | --- | --- | --- |
| `0x2ef3770..0x2ef37fe` | `c10ebdaa5d0aeb47f00439a82a0e64fa4b7852702a972e58507af4dcde793ea8` | 130/142; three four-byte relocations | `dbc61b1f59bf605bac63eec3617c72eaba77554d7090010172125c3093e187c6` |
| `0x43bbcd0..0x43bbd34` | `73703a5b3971432e511417988307a2a09ed57acaf4a5866dffa69a43a3bd567d` | 94/100; two four-byte relocations | `e0c38927ceaf2bb8520d2629b9e2d67c201b97af6bd304e6c7530a39d8278f72` |

The first conflict is the RawVec helper in
`RE-012-i3921-info-api-rebuild-time-helper/helpers.json`, SHA-256
`e11397c0e0b29c2e06d289187c414507676fe1e6dd23d905892a474da96b2030`.
The packet explicitly snapshots prior helpers and credits no new helper bytes.
Its row exactly equals the live owner with only `prior_candidate` omitted.
The live owner retains the original census identity and compiler digest.
The promoted source is `RE-002-node115-sort-reverse-link/linked-code.bin`,
offset 5997, length 142. All 142 bytes match the authenticated target.

The second conflict is a target-only instruction listing in
`RE-010-i3919-exchange-ownership-link-merge/observations.json`, SHA-256
`3a66e02010f993b30f728fc69a63fce027b150e46d79445fa6fc61fa55498180`.
Its exact fields are `start`, `end`, `rows`; there is no compiler source claim.
Instruction addresses are contiguous and their concatenated bytes match the
100-byte target FDE and original census target hash. Independently, the current
owner's source `RE-002-node115-vecdeque-growth-link/linked-code.bin`, offset
3000, length 100, matches the target and retains the original compiler digest.

## Repair and controls

Only the scoped census verifier recognizes these two exact file pins and
matching records. Changed pins, unknown paths, altered identities/extents,
additional source claims and changed bytes remain occupied. The helper check
also requires the exact live owner, historical census identity, original
compiler digest, and promoted source-body digest. The observation check
requires the #115 target digest and complete contiguous original target bytes.
Generation and all existing acceptance criteria are unchanged.

Two additional tests compare both extents to decoded target FDEs and actual
ELF bytes, validate both linked promotions, and reject corrupted snapshot
bytes, linked bytes, instruction bytes/addresses, IDs, targets, bounds,
historical digests, and source-claim fields. Existing negative controls remain.
The full census replay continues to verify all original compiler sections,
relocation masks, target hashes, FDE extents, sysroot locations and totals.

## Reproduction and limits

From the repository root:

```sh
make doctor
make verify
# Run only when indexes are absent:
make index fde-index
python3 -B -m unittest discover -s tests -p test_collections_monomorph_census_115.py -v
python3 -B research/work-items/RE-002-node115-collections-monomorph-census/census.py --verify
git diff --check
```

Doctor reported `analysis_ready: true`; exact rebuild readiness remains false.
The initial verify authenticated artifacts/imports and verified 9,888 packet
manifests / 71,928 entries, with 2,651 grandfathered rows. Index generation
validated the required digest and decoded 135,313 FDEs with no duplicate starts.
This repairs static replay only: no new function coverage, helper semantics,
fresh compiler provenance, runtime behavior or whole-node equivalence claim.
Full suite, catalogue and integration checks remain coordinator work.

Final scoped suite: **12 tests passed**, 46.850 seconds, exit 0. Both its
end-to-end check and the separate `census.py --verify` produced:

```
PASS: 3,536/3,536 relocation-qualified & sysroot-Location-verified, 2,625,379 B (2,517,481/2,625,379 = 95.89% raw-equal), 0 overlaps, rebuild=False
```

`git diff --check` passed. No original test was removed or relaxed.

## Later repeats of this census's own evidence (2026-12-17)

At main 5cb229b14d the end-to-end verify stopped at
`node115-coll-w12-231dc90 (0x231dc90..0x231dd79) overlaps occupied windows`.
The occupancy scan of other packets' JSON found three later records that are
not competing claims:

- `RE-004-node115-pair-indices/census.json` 0x231dc90 and
  `RE-005-ser-a-greeting-records/records.json` 0x231e050 list, without a
  window id, exactly this census's compiled body (`source_body_sha256`)
  against exactly the same #115 bytes (`target_body_sha256`).
- `RE-012-i3921-info-api-rebuild-coin-helper/helpers.json` copies, field for
  field, the live registry row that holds `node115-coll-w12-2ef3770`.

`repeats_census_comparison` and `repeats_registered_owner` skip only those
shapes. A record with any other body or target digest, an id, or a row that
differs from the registered owner still occupies the extent; the two new
tests check each of those controls against the real records.
