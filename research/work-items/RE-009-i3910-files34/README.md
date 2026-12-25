# RE-009 #3910 | Six historical file helpers now owned by Foundation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis only. Neither the node nor any probe was run.

These six entries are in the historical Storage map. Each replacement
retains its current Foundation owner, ID, label, full FDE extent and the
complete prior row, including any nested predecessor. Wave 4 had already
placed 13 fields in five windows. The sixth retained its original object.
The [prior rows](prior.json) were identical at upstream 179a52a43a,
the integration tree c26704e81e and origin/main caff1ec3c6.

| Entry | Inferred role | Bytes | Object raw | Previous raw | Open fields before | New raw |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 0x1501290 | Collect directory paths | 203 | 189 | 193 | 3 | 203 |
| 0x15020f0 | Prepare a parent directory | 210 | 186 | 198 | 3 | 210 |
| 0x15021d0 | Collect non-directory paths | 203 | 189 | 193 | 3 | 203 |
| 0x15026e0 | Format a temporary write failure | 132 | 103 | 111 | 7 | 132 |
| 0x1502b80 | Remove a file if present | 530 | 429 | 429 | 27 | 530 |
| 0x1502da0 | Prepare a file move | 482 | 422 | 446 | 10 | 482 |
| **Total** | | **1,760** | **1,518** | **1,570** | **53** | **1,760** |

The gain over the prior registrations is **190 raw-equal function bytes**.
Three separate compiler literals add **39 raw-equal data bytes**. All
comparisons use zero masks after placement. There is no additional function
count or Storage ownership credit. Existing unwind and callee registrations
receive no extra credit. This result leaves the component gates unchanged.

## Rebuilding the inputs

[emit.py](emit.py) reads the compiler objects and the companion linked image
without opening #115. It checks each live symbol's complete size, code outside
relocations, actual PIE references, linked callees, imports, data and dynamic
pointers. The JSON exports retain the compiler side and the distinct linker
layout of each probe. The compiled text, every zero placeholder and every
field's kind and addend are identical to the corresponding original object
records. After prediction, [replay.py](replay.py) also compares the 13 new
predictions for already placed operands against Wave 4 byte for byte.

* [checkpoint-listing.json](checkpoint-listing.json) is the ordinary locked
  directory probe. [shared.json](shared.json) uses the same source with the
  original shared-sort experiment. [shared.py](shared.py) reproduces the
  compiler calls of that experiment and stops before its fixture. Both
  produce the same entire 203-byte wrapper, CIE, CFA, fields and source
  predicate for each role. Their direct child variants differ. The ordinary
  build gives the 683-byte read_dir and 100-byte error conversion. Sharing
  the sorts gives the 242-byte pair and 274-byte projection collectors.
  No single listing build here reproduces all four children together.
  The primary wrapper bytes remain whole. The second build supplies
  independent callee identities at +71 and +169 only.
* [joined.json](joined.json) uses the existing
  [archive-dir32](../RE-009-i3910-archive-dir32/) profile with five base
  units and 256 app units. The same filters and borrowed runner reproduce
  the parent, write-error and move templates and their direct Rust helpers.
  The archived release was reread from its saved objects and companion PIE
  (SHA-256 `cfc74f0807158996983b29fa35bfe9e7ec08979dfd82bc4f5fbf4315910608a2`).
  The current 97 archive input checks passed. The older standalone parent
  graph failed a locked Cargo resolution after its hub dependencies changed.
  That lock and the negative run are preserved. No lockfile was rewritten.
* [publish-checkpoint.json](publish-checkpoint.json) is the original
  publication projection. It produces both correct whole templates but a
  428-byte Quoter, 550-byte stand-in runner and 173-byte I/O destructor.
  The joined probe gives 469, 1,614 and 209 bytes respectively.
* [app.json](app.json) is the independently authored file-utils workspace.
  It yields the complete 530-byte removal function and all 27 operands.
  The 24-byte interior-NUL error record points at the exact 42-byte message.
  The unlink thunk is the unique 40-byte compiler match, corroborated by
  the registered std entry.

All original dependencies use their existing release locks and licenses.
The selected compiler is rustc 1.95.0, LLVM 22.1.2, Linux x86-64, ThinLTO
and checked overflow. Whole probe PIE hashes can vary with scratch paths.
A build replay requires stable extracted compiler evidence and rechecks each
rebuilt PIE at its actual addresses.

## How the placements are selected

[place.py](place.py) blanks 24 intervals simultaneously, including all six
bodies, all three new literals, six header pairs, six FDEs and three LSDAs.
It removes the six parsed frames and all excluded registry entries from the
prediction view. It repeats the entire placement with 00 and cc fills.
The resulting code, literals, unwind bytes, candidate sets and outside
witnesses must be identical. The intact artifact and its original compiler
registrations are comparison inputs after this step.

The six entries are found by decoding outside calls. The checkpoint scan
and the archive scan use different GOT slots. The caller at 0x595b520 uses
both. Independent writers and the temporary-file path supply the other
entries. For PC32 and PLT32 the signed field is S + A − P. GOTPCREL uses
the unique slot with the selected RELATIVE or named GLOB_DAT relocation.
The unwinder import is located by its JUMP_SLOT, then checked against its
PLT instructions. The native allocator uses the existing sdallocx symbol.

The [placement report](records.json) records 51 witness instructions across
the placement and 55 external functions, including complete target digests.
A unique matching callee is accepted only with matching FDE length and fixed
compiler bytes. Repeated bodies require supporting calls from disjoint
functions. The regular-file and directory predicates identify the I/O
destructor. Typed file readers and separate file diagnostics identify the
formatter, bounded display and error constructors. Other quoting callers
fix QuoteError. This uses the assumption that adjacent file operations
share these specializations. The alias lists preserve the alternatives.

The two listing wrappers and their 274-byte collector templates are
indistinguishable before linking. Four outside collectors fit the latter
template. Their calls at displacement +67 reach 0x153f7b0, 0x153fe90,
0x153f470 and 0x1540a40. The two unplaced 832-byte compiler exports in
[the time-lock projections](../RE-012-node115-node-time-lock-directory/projections/)
give unique matches for the last two. Both loop tests are checked. The
directory path uses test-and-jump-on-nonzero. The other path uses a
comparison with one and jumps on inequality. For the observed boolean
values this agrees with the opposite branch in the ordinary Rust build.
This distinguishes the two without reading either wrapper's call operands.

| Literal | Bytes | Independent interval bounds |
| --- | ---: | --- |
| 0x43caba | 31 | Terminated fu.rs path and the invalid-command format |
| 0x446b0f | 6 | Five dynamic pointers to a terminated Tokio path and the missing-file format |
| 0x465a0c | 2 | Contiguous command words following zip_inner_retry and the temporary-directory word |

The two formats include their compiler terminators. The command word is the
entire unmerged two-byte object. Placement assumes the surrounding linker
order and tight packing. The move word is bounded without using the copy
helper's command operand, avoiding the earlier reverse dependency.

The unwind replay recomputes header positions by PC rank. The exterior
records bound one zR run and two zPLR runs. The Rust personality slot is
selected by its unique dynamic relocation. A separate 12-byte LSDA at
0x175cbc occupies the residual space after the write-error record. Its
complete two-site structure is decoded and excluded. The six new compiler
exports account for 406 decoded instructions, 49 CFA advances, 13 exception
intervals and 31 protected calls. All 15 predicted metadata records, 459 bytes,
agree with the ELF and the existing registrations.

The three ARGUMENTS operands in removal use the initial 32-byte static and
the +24 state. The outside accessor also determines the Once method table
and call location. The projection's initializer is 222 bytes. The separately
registered #115 callback at 0x1568de0 is 2,364 bytes. This build establishes
the binding and initial layout only. Allocator symbol resolution, the two
listing build variants and exact fixed callee bytes do not establish a
whole-program link, full transitive equivalence or runtime behavior.

## Checks from the repository root

Use Python 3.12 with Capstone 5.0.7, pyelftools 0.33 and NumPy. Use scratch
on the repository filesystem for the private registry check. It hardlinks
the static artifact for read-only comparison. The existing release-graph
checks also require the corresponding cached crates.

```bash
set -euo pipefail
p=research/work-items/RE-009-i3910-files34
a=research/work-items/RE-009-i3910-archive-dir32
s=research/work-items/RE-009-i3910-shell-reference
d=research/work-items/RE-009-i3910-storage-relocations-wave4
w=work/verify-3910-files34
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
sha256sum -c "$a/inputs.sha256"
nice -n 17 python3 -B -O "$d/rebuild.py" --self-test
nice -n 17 python3 -B "$p/replay.py" --self-test --out "$w/check"
nice -n 17 python3 -B "$p/check_registry.py" "$w/check"
nice -n 17 python3 -B -m unittest -v \
  tests.test_node_runtime_node_time_lock_directory_115 \
  tests.test_storage_i3910_relocations_wave4_115.StorageRelocationsWave4Test.test_manifest_integrity \
  tests.test_storage_i3910_relocations_wave4_115.StorageRelocationsWave4Test.test_rebuild_and_negative_controls
```

For fresh Linux compilation continue in the same shell with new scratch
destinations. The shared-sort profile uses the original crate-scoped
share-generics setting. All Cargo builds run offline, locked and serially.

```bash
export CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0 RAYON_NUM_THREADS=1 CARGO_NET_OFFLINE=true
nice -n 17 bash "$p/build.sh" "$w/build"
nice -n 17 python3 -B "$p/shared.py" "$w/build"
nice -n 17 bash "$s/prepare.sh" "$w/graph"
nice -n 17 bash "$a/joined.sh" "$w/graph" "$w/joined" 5
nice -n 17 python3 -B "$p/replay.py" --build "$w/build" --joined "$w/joined" \
  --self-test --out "$w/fresh"
cmp "$w/check/replacements.json" "$w/fresh/replacements.json"
cmp "$w/check/additions.json" "$w/fresh/additions.json"
```

[Linux output](linux-build.log) preserves the initial missing source path,
the old parent lock failure, the completed workspace builds and the four
fresh linked checks. [Static output](offline.log) includes the joined
build replay, Wave 4 recheck, proposed registry and seven focused tests.
[Controls](controls.json) records 3,010 rejects, including 468 alternate
same-shape targets, 66 field mutations hidden by normalization, swapped
collectors, opposite predicates and 13 incompatible linked child bindings.
The isolated registry separately rejects a revised predecessor and a
truncated literal. Exporting a proposal never edits the live registry.
