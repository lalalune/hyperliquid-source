# RE-009 #3910 · Joint checkpoint scanner and batch fold placement

Component `storage`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two independent Linux builds used checkout `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The registered symbol audit also ran at `2c46c34c441dc63fba8da456bbad33b24345207a`
and `6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0`.
All addresses are ELF virtual addresses, ends exclusive. The claim concerns
seven existing Storage windows only. No full-scope gate change.

## Question and prior evidence

Can one Rust object emit the slot-prefix scan, all three checkpoint scans
and all three final folds, including their exceptional paths? Can its
operands be placed with the seven bodies withheld? Previous independent
experiments matched the [prefix scan](../RE-009-i3910-slot-scan-match/README.md),
[checkpoint scans](../RE-009-i3910-checkpoint-scans/README.md) and
[folds](../RE-009-i3910-checkpoint-folds/README.md) separately. Their unlinked
bodies remain byte-identical to these sections. The earlier scan probes
had 240/586-byte fold callees in place of the 639-byte targets. The
[unwind sweep](../RE-002-i11364-unwind-sweep-storage/README.md) reported five
of these windows equal and two with padding differences. The present build
removes the latter differences at 0x3d4acf0 and 0x3d4b410 and checks the
actual link fields and placement of the whole adjacent unwind range.

[Link-order controls](order/README.md) reproduce all six fold orders. In two
links even the addresses of all 13 functions agree while two roles swap.
Keep both original input fields masked. The [new replay](order/replay.log)
also checks the locked build after the shlex update. It compares compiler
body bytes, relocations, their resolved roles, unwind records and both
placements across changes to the build directory and internal Rust labels.

## Reproduce

From repository root on Linux x86-64, use rustc 1.95.0 (59807616e,
LLVM 22.1.2), Cargo 1.95.0, libclang 18, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. The Rust step requires the offline locked dependency
cache for [db-table-delete](../RE-009-node115-db-table-delete/Cargo.toml)
and [checkpoint-hash](../../../src/node115-db/checkpoint-hash/Cargo.toml).
[rebuild.sh](rebuild.sh) checks both lock hashes. Its Linux probe links
against binding stubs with unresolved native references allowed. Neither
that executable nor the captured node is started. Only the three synthetic
tests run, with no relaxed linker flags and no DB handle or socket.

```sh
set -eu
p=research/work-items/RE-009-i3910-checkpoint-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare.py" --registry
python3 -B "$p/assignment.py" --registry
mkdir -p work
export LIBCLANG_PATH=/usr/lib/llvm-18/lib
for suffix in a b; do
    dir=work/checkpoint-placement-$suffix
    bash "$p/rebuild.sh" "$dir" >"$dir.log" 2>&1
    python3 -B "$p/order/replay.py" "$dir" --registry
    python3 -B "$p/unwind.py" "$dir"/joined/keep/*cgu.02*.o --registry
done
```

The --registry options additionally check current registrations and
`tools/unwind_registry.py`. The Linux recording predates that helper and
used the common `tools/unwind_compare_115.py` directly. [offline.log](offline.log)
has both compiler captures, independent object frame comparisons and test
results. [registry.log](registry.log) and [coverage.log](coverage.log) show
the subsequent disjoint-witness and repository comparator checks.
[build-a.log](build-a.log) and [build-b.log](build-b.log) preserve both
complete build logs. The existing native bindings produce warnings.
The negative control leaves the `release` function unused.

## Implementation and observations

[probe.rs](probe.rs) and [rows.rs](rows.rs) adapt the MIT experiments above.
The prior [dependency notices](../RE-009-i3910-checkpoint-scans/NOTICES)
apply. Three external append specializations keep their distinct growth
symbols. The two slot paths share one 417-byte decoder. Prefix removal
retains the decoded result. The checkpoint scan releases a rejected
payload before converting to an absent row. The fold consumes a second
copy of the summary after reading its two saturating counters. The scan
merges directly from the incoming lanes. These source choices are sufficient
to produce the observed code and remain inferred.

The probe uses opt-level 3, overflow checks, 16 codegen units for rows and
14 with ThinLTO for the scanner. [capture.py](capture.py) reads STT_FUNC,
the complete text sections, relocations, CIE/FDE and exception tables from
the object files without any node input. It canonicalizes the ThinLTO module
suffix of local symbol labels and identifies the anonymous Location by its
ABS64 pointer, path and source coordinates. The exact raw CGU 02 object is
49,032 bytes, SHA-256
`60731df26cfd3946f7469238450aa0a57f71f7c127be5702b6efc7fd43246b86` in
both builds. [object.json](object.json) and [control.json](control.json)
retain the selected raw object sections and fields. Directly dropping the
wrapper leaves the prefix scan equal but changes the checkpoint scanners
to 1,668, 1,804 and 1,918 bytes. The last still contains fixed-code
differences. The tests check malformed rows, key widths, original code
length, batch sizes, lane wraparound and saturating counters.

| Body | Caller | Extent | Raw equal | Group equal | Group-placed fields | Deferred offsets |
|---|---|---:|---:|---:|---:|---|
| Prefix | 0x3c27d33 | 0x3d4a1f0..0x3d4a639 | 990/1097 | 1097 | 30/30 | none |
| Slot | 0x3c282bf | 0x3d4a640..0x3d4ace4 | 1571/1700 | 1696 | 32/34 | +0x39e, +0x4e0 |
| Account | 0x3c27fdf | 0x3d4acf0..0x3d4b40c | 1695/1820 | 1816 | 31/33 | +0x40e, +0x550 |
| Contract | 0x3c2859f | 0x3d4b410..0x3d4bb8e | 1755/1918 | 1914 | 41/43 | +0x31d, +0x4d8 |
| Contract fold | full, tail | 0x3d4bb90..0x3d4be0f | 612/639 | 636 | 6/7 | +0x97 |
| Account fold | full, tail | 0x3d4be10..0x3d4c08f | 612/639 | 636 | 6/7 | +0x97 |
| Slot fold | full, tail | 0x3d4c090..0x3d4c30f | 612/639 | 636 | 6/7 | +0x97 |

## Disjoint evidence and remaining ambiguity

[compare.py](compare.py) hides all seven bodies, their padding and their
FDE records in the prediction view. It derives scanner starts from the
four external calls above, checks the three 1,000,000 thresholds and
bounds against the unwind start table, and binds the following operands.

* PLT, bcmp and memcpy come from the ELF imports. The remaining
  named GOT bindings require [disjoint symbol witnesses](witnesses.json)
  and a unique relative slot. The four distinct growth symbols use one
  ordered run of 96, 88, 96 and 40-byte row specializations among the
  dynamic records. The next two slots occur in all three adjacent
  table deletes. This assignment assumes first reference order across
  the four functions. The equal-stride specializations have other
  aliases individually.
* The [vacant-entry callers](../RE-009-i3910-vacant-scan/README.md)
  all select 0x64938a8 out of three Location copies and 0x46eccb0 out
  of five ReadOptions drops. Rust remaps the dependency source directory
  to the observed vendor path. The 109:51 record and path already have
  Storage data windows. Neither is counted again here.
* The decoders, status check and error release are unique under their
  compiler fields. The latter also has a [separate caller](../RE-009-i3910-slot-release/README.md).
  The two-vector concatenator in the three delete functions selects the
  shared reserve callee of the slice concatenator. Only one of twelve
  code-vector drops uses the observed Bytecode Arc specialization.
  Iterator and row drops admit just one adjacent matching pair. The
  remaining copies have disjoint direct users. The latter observation
  assumes retained code has users, with the adjacent-pair test serving
  as a second constraint. The same-build row-vector destructor inlines
  the loop and has 241 bytes. The 94-byte wrapper comes from the
  [separate teardown model](../RE-009-i3910-slot-vector-release/README.md).
* The three 769-byte Rayon dispatchers agree in this build outside their
  fields. Independent [bridge](../RE-009-i3910-checkpoint-rayon/README.md)
  and [row-consumer](../RE-009-i3910-checkpoint-consumers/README.md)
  templates distinguish their three table roles. Full same-build child
  identity is open. Dynamic report vtables and actual database contents
  are outside this comparison.

[raw.bin](raw.bin) gives 7,847/8,452 before relocation. [group.bin](group.bin)
gives 8,431/8,452 after 152/161 predictions and 8,416/8,416 outside the
remaining nine four-byte PLT32 fields. [comparison.json](comparison.json)
and [calls.tsv](calls.tsv) retain each operand. All three folds have identical
unlinked bytes.
Their assignment under permutations cannot be resolved from that template
alone. Six layouts generated before inspecting the group differ from the
target by 8, 16, 16, 12, 12 and 0 bytes, minimum pairwise distance eight.
In a separate check, exposing only the fold dispatches predicts both calls
per scan, and exposing only those scan calls predicts all three dispatches.
Both agree with the unique layout. [placed.bin](placed.bin) therefore has
8,452/8,452 using these counterpart references. The nine fields remain
explicitly deferred for simultaneous prediction.

## Resolving roles with two masked callers

[assignment.py](assignment.py) makes a second prediction with disjoint
witnesses for the seven remaining calls. The three fold entry points
have no direct E8/E9 or RIP-relative LEA references elsewhere in .text
after excluding this group. No dynamic relative relocation or dynamic
symbol names them. The local compiler object places the folds in slot,
account, contract order, which fails on the node. No compiler-order
assumption is used for the fold assignment.

Before reading the group, the script takes the first two fold addresses
in the unwind index and locates their dispatcher fields in the unlinked
object. It then opens only the two four-byte fields at 0x3d4bc27 and
0x3d4bea7. Those sites resolve to 0x3d9d480 and 0x3d9c4c0, the contract
and account dispatchers identified earlier through the consumer and
encoder chain. This leaves slot for the third fold. The role assignment
fixes all six calls from the scans and the last fold's dispatcher. No
scan call or third fold output contributes to the assignment. Both input
operands remain zero in [anchored.bin](anchored.bin), each covered by
a single PLT32 mask at +0x97 in [anchored.json](anchored.json).

The resulting comparison predicts 159/161 fields and matches 8,446/8,452
bytes, including all 8,444 outside those two masks. All four scan bodies
and the slot fold are exact. The other two match 636/639 each. This is
one set of seven replacement windows. The stricter simultaneous holdout
above is a control for the cost of the two observations. Neither result
counts a function twice. [registration.log](registration.log) records
the repository loader's checks on these seven records and two data ranges
in isolation. The independent full-registry overlap audit is described below.

[assignment.log](assignment.log) reproduced byte-for-byte on Linux and
macOS. With only one of the three observed calls, either of two layouts
remains possible. Every two-call subset identifies the same assignment.
Swapping the roles in any such pair mispredicts two held-out scanners.
Three duplicate destinations and twelve one-byte shifts also fail.

## Unwind and negative controls

[unwind.bin](unwind.bin) holds a 32-byte shared CIE, then seven adjacent
FDEs at 0x125b3c8 (636 bytes) and seven adjacent compiler LSDAs at
0x305068 (384 bytes). FDE positions use .eh_frame_hdr, the common CIE
comes from adjacent FDEs, and the first LSDA address follows from the
next external FDE minus the seven compiler table lengths. The CIE personality
resolves independently to rust_eh_personality through a unique dynamic slot.
All 1,052 bytes agree without masking. Only 1,020 are specific to these
functions. The dedicated #11364 parser also verifies the seven
[unwind records](unwind.json) including the account and contract CFI
without stripping padding. It reports 372 meaningful LSDA bytes over
55 call-site entries, excluding the three alignment bytes after each
scanner table. The full comparison includes those 12 bytes.

The recorded controls reject 23 missing-input and hidden-read cases,
all 161 shifted fields, 8,452 code flips, 1,052 unwind flips and all
five incorrect assignments. An overlap check across the inline records
and all referenced shards at
`6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0` covered 132,856 code windows and
71,336 data windows. The seven code windows were already registered.
Neither function-specific data range was registered. There is no new
function credit. The unresolved question is whether independent linker-order
evidence can select the three identical fold bodies with their caller
and dispatcher operands withheld together.
