# RE-009 #3923 · ABCI unwind records for node #115

[ledger.tsv](ledger.tsv) covers all 2,392 first-party ABCI windows registered
at `d6bea739e5834ea27088a9267d4865b8028aaae4`. The Linux x86-64 target
has SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
It is read as data only. No captured or rebuilt program is run.

| Result | Functions | FDE bytes | Exception table bytes |
| --- | ---: | ---: | ---: |
| Equal | 2,272 | 111,088 | 28,341 |
| Padding difference | 31 | 2,604 | 1,079 |
| Open | 89 | 6,660 | 3,377 |

The remaining 120 rows are selected by `--remaining`. A matching
exception table alone does not establish a matching call frame program.

## Scope and evidence

The denominator is the registry's node115 windows with component abci
and no dependency tag. It includes the size mismatch at `0x452aab0`.
Functions with no registration are outside this table. Registrations
and owner moves since the issue's earlier snapshot change the denominator.
Every selected extent must match a target FDE and the registered body digest.

1. The original bulk survey alone has 761 equal rows in this set. The
   repository's `tools/unwind_registry.py` imports that survey and later
   ledgers, checks their record digests against the target and gives
   2,191 equal, 16 padding and 185 missing results. Its evidence paths
   below research/work-items identify the winning sources.
2. [supplement.tsv](supplement.tsv) indexes 66 compiler records for 63
   of the unresolved starts in 47 packets. Each pointer gives the packet,
   zero-based record index (a dash for the top-level spot-user writer)
   and compiler-side field. The checker verifies the target SHA-256 and
   function digest and compares range, CFA program, CIE, personality,
   LSDA and type references. It uses the four-byte padding rule of
   `tools/unwind_compare_115.py`. This adds 52 exact results for missing
   starts and resolves two earlier padding differences. For `0x1f3d760`
   the earlier JSON restore build differs in range and LSDA, while the
   state JSON visitor matches. Both observations remain in the supplement.
3. [rebuild.py](rebuild.py) checks 21 functions from ten Rust probes. It selects the
   object function by extent and original unlinked body SHA-256 and checks
   its code against the target outside the object relocation fields.
   [frames.json](frames.json) records the parsed compiler fields.
   Twelve frames agree exactly. These are state setup, the vote collector,
   both vote steps, three apply callers, three table loads and two JSON
   readers. Nine differ in padding only. These are the weighted median,
   five set visitors, two list visitors and the table expansion helper.

4. The [HST restore packet](../RE-009-i3923-abci-json-hst/README.md)
   stores two compiler records after pointer placement. The checker
   compares the entire CIE, FDE and 400-byte exception section with
   the target for each of `0x4000c30` and `0x40fd150`. Each parsed
   exception table spans 397 bytes. The trailing three alignment
   bytes are verified but excluded from the totals above.

5. [copies.tsv](copies.tsv) links 13 additional starts to 11 independently
   checked originals. Seven use the compiler supplement and six use the
   shared importer. These are comparisons through a verified original,
   not 13 new builds.

### Checking a copy

The [copy survey](../RE-001-node115-exact-copy-registration/README.md)
records the original compiler slice for both strict copies and copies with
different referents. The checker requires a direct link to the original,
reads the unplaced body and verifies its SHA-256. That body must match both
complete target extents outside the survey's relocation fields. A record
with filled fields must point back to its compiler input.

The original must already have an exact compiler comparison from the named
source before any copies are considered. The checker compares all six
parsed frame fields at both addresses, including the exception table and
the referenced types. A padding-only match is insufficient. This establishes
unwind equality by transitivity. It does not establish that the two functions
call identical helpers or have equivalent behavior.

### Replaying additional compiler records

For the seven `models/unwind` rows, the compiler frame belongs to a
model shared across one or more addresses. The checker hashes the
model's slice of bodies.bin and requires the recorded source digest,
the target extent and a consistent verdict across all matching models.
It never chooses a model by looking for a matching unwind program.

Fourteen rows preserve complete binary records. Six store an unplaced
FDE and CIE without an exception table. Three store the placed FDE
with its CIE. Two sequence writers also preserve their placed exception
tables. For the root digest and both end-of-block root selectors, the
checker resolves the function, CIE, LSDA and personality references
using the original object records. It compares the complete records
and exception bytes against the authenticated ELF. Packet fields that
contain only a target frame cannot supply a compiler comparison.

### Resolving repeated bodies

The two JSON readers use a single Rust symbol from the quorum packet.
The verifier selects it using that packet's symbol pattern and the
unlinked body digest. It compares the frame separately at each target
address. Both 253-byte exception tables match. The three table readers
share unlinked bytes but call different scan shims. The verifier follows
each shim's relocation to its external scan symbol before selecting the
compiler frame.

The quorum probe uses a temporary copy of its workspace with path
overrides to vendored crates. The new offline lock must keep the original
package names, versions and dependency edges. This checks the dependency
graph, not the provenance of the crate archives. No original lockfile is
changed. The other probes reuse their packet build functions or scripts.

Each start counts once. An exact comparison takes precedence over a
padding difference or other mismatch. Open means no complete record was
found in these sources. FDE and LSDA sizes follow the shared checker.
They do not include shared CIE or search-table bytes and are not a claim
of unique file coverage. No registry, byte total or gate changes.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Cargo and the
repository's Python dependencies installed, run

```sh
p=research/work-items/RE-009-i3923-abci-unwind-ledger
python3 -B "$p/rebuild.py"
python3 -B "$p/ledger.py"
python3 -B "$p/ledger.py" --remaining
python3 -B tools/run_tests.py tests --only tests/test_abci_unwind_ledger_115.py
```

The first command compares the rebuilt objects with frames.json. The
second compares the live registry and evidence with the committed table.
The tests keep the snapshot membership fixed across later owner moves.
For an intentional refresh, use `rebuild.py --write`, then
`ledger.py --write`, update summary.json from stdout, review any new
evidence and regenerate the manifest.
