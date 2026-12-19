# RE-001 · #11387 / #3929: 131-directory version evidence join

Component: foundation / build provenance. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`, fetched from origin/main before
research. Prior branch `codex/replay-13-01a2856f-repair3` remains untouched.
New code and documentation: MIT. Static, offline observations and explicitly
bounded inferences; no node execution, downloads, source edits or coverage credit.

## Result and interpretation

`measurements.json` joins **all 131 z_vendor directories** from the RR-03 audit
to freshly read target paths, Rust Location descriptors, the current hl-node
lock, directly vendored source manifests, twelve retained compiler censuses,
and their build/feature declarations. Package names are not deduplicated:
the two socket2, hashbrown and secp256k1 directories remain distinct.
`z_forks/hyper-fork` is a separate supplemental object, outside the 131 rows.

The machine-readable `version_status` counts are **18 exact, 2 range, 111
missing**. These are evidence constraints, **not 18 proven source releases**:

- `exact` means an exact version label embedded in a vendor directory path.
  `constraint_scope=embedded_version_label` and
  `full_source_release_identity=unresolved` explicitly preserve the possibility
  of edited sources bearing that directory name.
- `range` is a finite tested compatibility set, not a semver interval or proof
  excluding every untested release. serde_json retains 1.0.149–1.0.152;
  indexmap retains 2.10.0 as the one compatible release in the prior nine-release
  test. A singleton tested set does not establish unique historical identity.
- `missing` means this join has no release-discriminating constraint. Candidate
  body matches, available source versions and manifest pins remain visible and
  are not promoted to exact version evidence.

80 directory rows have selected body witnesses; 106 have direct harness
feature declarations. Historical approximate coverage is retained for every
row, separately from these witnesses. An absent witness in these twelve censuses
is not evidence that no other repository packet has one. The twelve-census join
is deliberately bounded and its complete input list is hashed.

The lock check reports 13 constrained rows missing from hl-node, five conflicts,
two compatible candidates, and 111 unconstrained rows. Conflicts are
secp256k1-0.30.0 (lock 0.29.0), shlex-1.3.0 (2.0.1), both socket2 labels
(0.6.5), and serde_json (1.0.154). Neither a matching lock entry nor a manifest
feature declaration establishes what #115 compiled.

## New source-version discrimination

The replay independently decodes all **372 serde_json Location descriptors / 59
unique coordinates**, checking every descriptor and path address against the
retained release comparison. It then tests the current checkout's source files,
including 1.0.157, and compares complete-line hashes to the prior compatible
release reference. No source text is copied into the packet.

| serde_json source | Occupied target coordinates / 59 | Equal reference line hashes / 59 |
| --- | ---: | ---: |
| 1.0.152 | 59 | 59 |
| 1.0.154 | 46 | 40 |
| 1.0.157 | 33 | 21 |

This extends the prior release evidence to the actual vendored sources in this
checkout. Occupied coordinates are only a necessary condition under an
unmodified-source-layout assumption. The prior four-release ambiguity remains;
this packet does not rerun the prior archived-release compiler experiments.

The replay also rechecks **22 indexmap descriptors for four markers** and
compares full reference lines in the four locally available versions:

| indexmap source | Reference lines at target coordinates / 4 |
| --- | ---: |
| 2.7.1 | 0 |
| 2.10.0 | 4 |
| 2.14.2 | 0 |
| 2.15.0 | 0 |

The newer versions no longer contain `src/map/core.rs`; this is recorded as
`source_file_present=false`, not silently skipped or treated as a parser error.
The measurements retain actual candidate line numbers, hashes, and missing-path
flags. These comparisons add exclusions under the stated source-layout
assumption; they do not prove an exact release or a private fork revision.

## Evidence and build features

All addresses ending in `_va` are ELF link-time virtual addresses. Path-witness
`file_offset` values are file offsets. The reader restricts Location records to
`.data.rel.ro`, resolves `R_X86_64_RELATIVE` pointers into `.rodata`, requires a
zero pointer placeholder, a bounded length, nonzero line/column, the exact
vendor/fork prefix and an `.rs` suffix. The independent path-prefix inventory
must equal the audit's complete 131-directory set.

Selected census body SHA-256 values are checked against current target `.text`
bytes. This validates target witness identity only. Source body hashes, versions
and build contexts are imported evidence, not new source-byte comparisons;
source relocation processing, FDE boundaries, helper/data/vtable closure and
neighbor-release discrimination are **not** re-proven here. No byte masks or
new matched-byte totals are applied or claimed.

The four compiler stamps and seven DT_NEEDED names are freshly read and checked
against the retained build plan. Per-row `build_feature_evidence` points to
actual parsed manifest declarations. Defaults, optional dependencies, target
cfgs and transitive feature unification are not resolved. All target feature
closures remain explicitly missing; compiler profiles from prior censuses are
rebuild contexts, not recovered global target flags. Hyper body evidence with
fork provenance is kept out of vendor rows. Unattributed hyper-compatible
bodies remain marked `census_attribution_unseparated`. Candidate versions are
joined by package name, not asserted to belong to every versioned directory;
`directory_binding` distinguishes an exact path witness from a name-only join,
and `embedded_label_in_candidates` exposes disagreement with version labels.

## Replay and verification

From the repository root, using Python 3.12.3 and pyelftools 0.33:

```sh
p=research/work-items/RE-001-i11387-r6w13-crate-version-join
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Default replay reads only repository files, computes the entire join anew,
runs six controls and requires byte-identical `measurements.json`. It never
executes a captured or rebuilt binary. `--write` regenerates only that file
inside this new packet; it is not needed for verification. Inputs and their
SHA-256 values are in the measurements. Raw compact results are in `replay.log`;
exact tool versions, source commit and validation outcomes are in
`validation.json`. Compiler availability is recorded; no build is claimed.

Controls reject a dropped crate, wrong target digest, an unsupported exact
serde_json claim, a fork witness inserted into a vendor row, a full-source
identity overclaim and a one-byte corruption of a target byte witness.
`make doctor`, `make verify` and `make reproduce` passed, with verbose logs under
`work/w13-*.log`. Full tests/catalogue and integration builds belong to the
coordinator. Final fetch/input-drift information is in `validation.json`.

## Re-measurement after lock updates (round 2)

The default replay later failed with `measurements drift` because joined
repository inputs changed on main after commit `3c71fd8fad`:
`src/hl-node/Cargo.lock` (SHA-256 `2ee55e11...` to `3b692c8a...`), the RR-03
`audit.json`, the build plan, and two newly vendored manifests
(`impl-serde-0.4.0`, `primitive-types-0.12.2` under
`src/node115-risk-outcome-rmp/vendor`). Target-derived content did not change:
the 131-directory universe, the 18/2/111 `version_status` counts, the 372
serde_json and 22 indexmap descriptors, the source-position tables and all six
controls replay identically. The original `measurements.json` (SHA-256
`765b92d5...`) is kept byte-for-byte because
`RE-002-node115-tokio-revm-keccak/compare.py` pins it; its keccak-asm row is
unchanged in the re-measurement. The regenerated join is
`measurements-0d3bec25ac.json` (from origin/main `0d3bec25ac`, hashed inputs
166 to 168); the only `replay.py` change is that `--write` and the default
drift check now use that file. `replay.log` was re-recorded. Because the
hl-node lock keeps moving on main, the default replay now still requires every
derived field and the input path set to be identical, but accepts changed input
digests (the lock, the build plan, the audit) and changed `hl_node_lock_versions`
/ `lock_assessment` fields, printing `LOCK DRIFT` / `INPUT DRIFT` and one
`LOCK ROW` line per changed row instead of failing. Changing any derived value
in the recorded file (control: bytes `location_count` 204 to 205) still fails.

Only the lock join moved. Original (commit `3c71fd8fad`) versus current:

| lock_assessment | original | current |
| --- | ---: | ---: |
| conflicts_with_recorded_constraint | 5 | 3 |
| compatible_candidate_present | 2 | 4 |
| missing | 13 | 13 |
| unconstrained | 111 | 111 |

serde_json (lock 1.0.154 to 1.0.152, inside the retained 1.0.149-1.0.152 set)
and shlex-1.3.0 (lock now carries 1.3.0 beside 2.0.1) became compatible. The
three remaining conflicts are secp256k1-0.30.0 (lock 0.29.0) and
socket2-0.4.10 / socket2-0.5.7 (lock 0.6.5). Rows with any lock entry rose
from 29 to 31 (bzip2-sys `0.1.13+1.0.8` and rocksdb `0.21.0` are now locked;
both stay `unconstrained` in this join). itoa (1.0.19 to 1.0.11) and memchr
(2.8.3 to 2.8.2) changed lock versions but carry no constraint here. The
text above this section describes the original `measurements.json`.

## Remaining scope

This is a reviewable evidence increment, not closure of #11387 or #3929.
No original Cargo.lock or complete feature closure has been recovered. All
131 complete-source identities remain unresolved. No node build, two-build
experiment, shared-library integration, registry change or component gate is
claimed. The next discriminating work is a changed function or source position
separating serde_json 1.0.149–1.0.152, and an expanded version test around
indexmap 2.10.0; any additional archive acquisition needs separate authorization.
