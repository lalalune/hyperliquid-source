# RE-002 · #11391 · Chrono codegen units in node #115

**Inference for foundation build provenance.** Use 16 codegen units for Chrono
in the tested Linux x86-64 ThinLTO configuration. Three counts reproduce the
same 67 functions. Only 16 also reproduces their order. The test distinguishes
an effective package setting. An explicit override to the same value and
inheritance from the release profile remain indistinguishable.

Target `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c4db87ea0eec8e557ab3191dcd55b63777366089`. The shared checkout moved
to `78c6921a92e7a019048e91da591d918cfe9e1784` by verification. The target,
two registry shards, lock and ELF reader inputs were unchanged across
those revisions. This packet is the only durable change from this worker. All addresses are ELF VAs before any runtime slide.

## Evidence

The [earlier sweep](../RE-002-i11391-codegen-units-sweep/README.md)
matched `IsoWeek::from_yof` only at 1, 2, 4 and 8 units, and other Chrono
functions only at 8 or above. Its [requests manifest](../RE-002-node115-deps-wave-requests/Cargo.toml)
disables Chrono defaults and enables serde. It varies the whole profile.
Here the final crate stays at 16. Only Chrono varies, with clock support
motivated by the node's UTC, local clock and TZ parser bodies. Both 8 and
16 reproduce the 296-byte IsoWeek body under its relocation mask.
The old eight-unit intersection is specific to that harness. The consumer
and feature set both changed, so the reason for that difference is unresolved.

**A pair that separates the tie.** The following two bodies match under
relocations in all three maximum-match builds. Probe VAs are actual linked
symbol starts. Parentheses give zero-based pre-link IR module indices.

| Complete #115 FDE | Function | 14 | 16 | 19 |
|---|---|---|---|---|
| `0x1629fb0..0x162a15c` | NaiveDateTime::checked_add_offset | 0x25c10 (7) | 0x294b0 (13) | 0x2a630 (13) |
| `0x162ab10..0x162ac38` | IsoWeek::from_yof | 0x25880 (6) | 0x2a000 (14) | 0x2a390 (12) |

This pair was identified after the sweep. The full order test uses every
qualifying body, including those outside the pair. It needs no estimate of
where input object boundaries lie.

| #115 caller | Call site | Instruction bytes | RELATIVE slot | Destination |
|---|---|---|---|---|
| Log handle 0x15a6510 | 0x15a6528 | ff1562a4f304 | 0x64e0990 | Utc::now 0x1629690 |
| Same | 0x15a653a | ff1578a5f304 | 0x64e0ab8 | checked_add_offset 0x1629fb0 |
| Parsed::to_naive_date 0x1627430 | 0x162777d | ff153d94eb04 | 0x64e0bc0 | from_yof 0x162ab10 |
| Local::now 0x16297a0 | 0x16297b2 | ff15d871eb04 | 0x64e0990 | Utc::now 0x1629690 |
| parse_offset 0x16233b0 | 0x162340a | e871feffff | direct | parse_hhmmss 0x1623280 |

The verifier resolves RIP displacements and checks the ELF relocation
addends. It tests the last three calls at matching offsets in the 8, 14,
16 and 19 links. The first two belong to a separate registered caller
outside the probe. No claim of complete helper or data closure.

## Implementation and comparison

[build.sh](build.sh) builds the [MIT consumer](probe.rs) and published
libraries directly using rustc 1.95.0, host x86_64-unknown-linux-gnu, O3,
overflow checks on, default unwind and release debug assertions, library
bitcode and final ThinLTO. The linker retains relocations for inspection.
Chrono 0.4.38 uses std, alloc, clock, now and serde. The extra `bare16`
control omits serde only. Versions and archive checksums come from the
[wave 18 lock](../RE-002-node115-chrono-uint-wave18-census/harness/Cargo.lock).
This is a small, explicit Linux feature selection. No production lockfile
or complete Cargo feature resolution is claimed.

1. Take every Chrono record in `research/byte-windows/dep-vendored-crates-01.json`
   with start in 0x161de30 through 0x162c230 inclusive. Verify each SHA-256,
   header index, CIE encoding and FDE start and range, plus the log caller
   in `foundation-log-handle.json`. Remove the legacy symbol hash for name
   pairing. Exclude all eight records with repeated paths (three read_int,
   two parse_internal and three closures). The 79 remaining names are
   hypotheses from earlier builds. Require a unique linked text symbol,
   a full matching probe FDE and equal length to compare bytes.
2. Mask only four bytes at each probe `.rela.text` field inside the symbol.
   Accepted x86-64 types are PC32, PLT32, GOTPCREL, GOTTPOFF, TPOFF32,
   GOTPCRELX and REX_GOTPCRELX. Only PC32, PLT32 and GOTPCREL occur. Require at least 36 unmasked bytes and
   zero differences there. Keep nulls and unequal extents separately.
3. In target order count pairs with decreasing probe VAs. Separately compare
   unique pre-link definitions by sorted CGU filename and IR line order.
   This checks partition order before linking. It shares the name mapping.
   No inversion penalty, inferred object count or missing-body imputation.
4. Flip the first unmasked byte of every match, check that a GOT slot
   shifted by eight cannot supply the same destination, and swap two
   adjacent matched VAs in the 16-unit order. All mutated bodies fail and
   the swap adds one inversion.

## Results and limitations

[All 35 comparisons](results.txt) cover 1 through 32, 64 and 256 units
plus the serde control. Two separate builds must agree on every measured
record, including linked text hashes. Counts include raw matches.

| Chrono units | Matched / 79 | Raw | Inverted pairs | IR inversions |
|---|---:|---:|---:|---:|
| 8 | 60 | 21 | 314 | 636 |
| 14 | 67 | 21 | 110 | 256 |
| 15 | 66 | 21 | 84 | 162 |
| 16 | 67 | 21 | 0 | 0 |
| 17 | 66 | 21 | 42 | 54 |
| 18 | 66 | 21 | 8 | 63 |
| 19 | 67 | 21 | 18 | 75 |
| 16 without serde | 66 | 21 | 6 | 12 |

Every variant's matched set is a subset of the 16-unit set. The three
ties cover the same 31,920 bytes of 44,031 and the same 2,211 pairs.
At 16, 21 bodies (1,289 bytes) are raw-equal, 46 qualify only under masks,
nine have different extents and three lack a unique linked counterpart.
On just the 41 bodies shared by all builds, 16, 18, 23 and bare16 all
preserve order. That smaller test cannot resolve them. The full test
depends on those extra matches and on object ordering surviving integration.

The [build plan](../RE-002-node115-build-plan/README.md),
[patch analysis](../RE-002-node115-private-forks-patch-analysis/README.md)
and [toolchain notes](../../../docs/TOOLCHAINS.md) infer 16 for four
first-party crates. This dependency independently supports that value.
Other Chrono versions, feature combinations, metadata, imports, untested
counts and link reordering remain open. There is no inference for private
forks or other packages. No new windows, native-library validation,
integrated link, runtime result or gate credit. Next check whether the
same order survives the integrated dependency graph and resolves the
timezone extent differences at 0x162aff0 and 0x162b390.

## Reproduce

From the repository root on Linux x86-64. The recorded run used Python
3.14.10, GNU nm 2.47, rustc 1.95.0 and its LLD 22.1.2. The short check
uses the target, registry shards, repository ELF readers and saved data.
It rechecks seven stored linked bodies and recomputes the table from
the recorded scores. The full check requires the five cached crates in
[validation.log](validation.log). Only pinned source build scripts for
serde and serde_core run alongside the build tools. The probe and node
are never executed. No network, repository-wide checks or git writes.

```sh
p=research/work-items/RE-002-node115-i11391-pair-b
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
# Use two fresh names under work/i11391-pair-b for a full replay.
bash "$p/build.sh" C && bash "$p/build.sh" D
python3 -B "$p/verify.py" C D
```

The original runs used A and B and `--write` to save the compared
outputs. Each library build and link runs serially. [records.json](records.json)
holds VA, FDE VA, length, registry ID, path and digest per record.
`order` is the filtered target VA list. Corresponding `cells` contain
probe VA, length, mask index, raw differing bytes and unmasked differing
bytes. Two fields indicate unequal length and null indicates no unique
symbol. Masks list offset/type pairs. `ir` contains zero-based module
and line pairs, or null for missing or ambiguous definitions. `calls`
give caller, instruction VA, bytes, slot (zero for direct), destination.
`ISO` in the table signals a qualified from_yof match. `common_inv`
uses only the intersection across all cases.
