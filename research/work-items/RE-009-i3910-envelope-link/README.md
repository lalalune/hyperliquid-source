# RE-009 #3910 · One archive reader link through transaction cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses throughout. The node and generated programs were
read statically.

The 446-byte block destructor now reaches the expected 330-byte transaction
destructor from both call sites. Its four distinct variant transfers also
agree. [records.json](records.json) contains the nine complete rows from
one Cargo link. The previous [block experiment](../RE-009-i3910-body-link/)
had two rejected references in the first four rows. All 137 references
now pass the same reference classifier.

| #115 | Linked reader | Role | Bytes | References | LSDA sites |
|---|---|---|---:|---:|---:|
| 0x2698000 | 0xaa2210 | Archive scanner | 1,484 | 41/41 | 15 |
| 0x26b51d0 | 0xb258f0 | Pair cleanup | 696 | 24/24 | 14 |
| 0x231bc30 | 0xb20e40 | Row projection | 514 | 12/12 | 7 |
| 0x26ac2d0 | 0xb25600 | BlockBody | 446 | 13/13 | 6 |
| 0x23001a0 | 0xaa4ab0 | EthereumTxEnvelope | 330 | 21/21 | 10 |
| 0x22fb2f0 | 0xaa47e0 | Signed 1559 | 241 | 10/10 | 4 |
| 0x22fb3f0 | 0xaa48e0 | Signed 2930 | 241 | 10/10 | 4 |
| 0x230fe00 | 0xaa57e0 | TxEip4844 | 178 | 3/3 | absent |
| 0x230fec0 | 0xaa58a0 | TxEip7702 | 182 | 3/3 | absent |

Of 4,312 text bytes, 3,786 agree in the original Rust objects and 3,806
in the linked reader. All 3,764 bytes outside the 137 four-byte RELA fields
agree. Existing placements cover the first four callers. New predictions
cover 1,172/1,172 bytes of the last five rows without masks. These include
a cross-check of the [earlier detached transaction placement](../RE-009-i3910-drop35/).
Only the two signed arms change the registry comparison. Both have
205/241 previously equal bytes and nine open fields, now 241/241, for
72 additional equal bytes. Their identifiers, foundation attribution,
vendored-crates dependency and prior records are preserved. The scanner
remains the sole first-party Storage function in this experiment.

## One compiler and linker graph per case

The [build](build.sh) uses the real pinned scanner, 32 archive codegen
units, rustc 1.95.0, Alloy consensus 2.1.1, RocksDB, 251 inline threshold
and the [DCE](../RE-009-i3910-spec35/) and block-link profiles. The
application stays at optimization level 2, the archive library at 3.
The custom new-pass-manager pipeline always ends with `thinlto<O2>`.
The independent variable `--lto-O2` or `--lto-O3` below is the global
rust-lld option. [vec.patch](vec.patch) retains pointers to Rust's
`drop_in_place` for four vectors of existing Alloy types in the private
reader harness. [direct.patch](direct.patch) removes that vector layer.
Neither patch changes the scanner, serializer, stored rows or Cargo graph.

| Complete build | Additional retained types | Linker | Reached envelope | First four rows |
|---|---|---|---:|---:|
| plain2 | None | O2 | 1,008 B | 88/90 |
| plain3 | None | O3 | 1,056 B | 88/90 |
| direct3 | Four variant types | O3 | 1,056 B | 88/90 |
| vec2 | Four vectors | O2 | 314 B | 88/90 |
| vec3 | Four vectors | O3 | 330 B | 90/90 |

The [two decoded envelopes](shape.log) first diverge at +0xc. At O2
the legacy and 4844 cases jump to the shared state check at +0x72.
At O3 the same range check is emitted at +0x36, +0x5c and +0x82.
The extra two copies account for the sixteen-byte difference. The
experiment identifies sufficient compiler settings and typed consumers.
The original #115 source and optimization flags
remain unknown.

The selected reader SHA-256 is
`c49f57c66d42c6911a0943148d767bb5ed1064e370524dc042b0822924cf39c2`.
[capture_tx.py](capture_tx.py) and the pinned body-link checks follow
the live scan's +0x4f9 and +0x4c5 transfers, the pair's +0x2b and
+0x233 calls, then the block's +0x31 and +0x161 calls. The envelope's
+0x49 and +0x6f are E9 jumps to signed 1559 and 2930. Its +0x52 and
+0x78 are E8 calls to 4844 and 7702. Offsets name the displacement.
The five lower sections come from the same archive codegen unit 12.
The link map and every live section of that member identify one cache
object. The switch is also in that member. Its PIE table at 0xa291c
has the same four internal labels as the unlinked PC32 relocations.
The classifier's temporary copy of target operands is discarded.

[links.json](links.json) retains every case, original compiler bodies,
relocations, reached destinations, rejected helper bytes, all cache file
hashes, frames and hashes of the full maps. [logs](logs/) contains
the actual compiler commands, diagnostics and relevant map excerpts.
[bindings.json](bindings.json) retains the live GOT and PLT resolutions.
The positive object, PIE and target agree in all nine CIE and CFA programs,
personality and exception data, including both absent leaf LSDAs.
The direct3 negative has four extra terminal CFA no-ops on the projection.
They are recorded and checked separately for that rejected control.
[repeat](repeat/) is an independent cold Cargo target with 194 cache
members. The main five builds each have 196. A separate preliminary
matrix with 202 members is retained under [initial](initial/), including
the extra CFA padding in three of its controls. The complete executable
hashes vary across source and dependency build paths. The exported
records and 1,172 placed bytes agree across the three positive links.

## Independent placement and its assumptions

[trace_tx.py](trace_tx.py) detaches the [compiler records](compiler.json)
from the live build. The [solver](predict_tx.py) receives those records,
a prior compiler literal and the pinned entry extents. It replaces all
nine complete text ranges at once with 0xcc and again with 0x90. Both
runs must return the same [proof](prediction.json) and [bytes](placed.bin).
The FDE index remains visible. This is a placement test with known window
boundaries. It makes no claim of discovering the entire function inventory.

* Of 37 remaining direct callers of 0x23001a0, one, 0x22def80,
  also calls exactly two distinct 241-byte, one 178-byte and one
  182-byte target. The search decodes every candidate from its FDE
  start. The caller's bounded byte dispatch at 0x5e99a4 ties tags 1
  through 4 to four distinct decoders. Each decoder has one other
  direct call in that caller. The following direct call at each of
  those sites receives the same stack buffer and has the expected
  drop extent. This selects 2930, 1559, 4844 and 7702 in order. The
  repeated decoder and argument pattern is the inference behind the
  names. Indirect callers are outside this census.
* The 26 outside compiler peers consist of two signed 1559, two
  signed 2930, fourteen 4844 and eight 7702 shapes. The runtime symbol
  uses agree across all relevant peers. The message and source
  coordinates differ between the signed peers. Three separate panic
  sequences in the dispatch owner agree on 0x5eb26c and 0x642de88,
  the futex.rs location at line 91 column 18, and the panic GOT slot.
  This uses the common-caller assumption and preserves the conflicting
  peer constants.
* Object switch addends 29, 106, 72 and 89 encode internal labels
  29, 102, 64 and 77. Exactly one of 1,948,045 aligned four-word
  candidates in .rodata reaches those labels, at 0x5e9d4c.
* [verify_tx.py](verify_tx.py) checks the predictions against the
  original ELF and the [prior signed records](prior.json) only after
  placement. [offline.log](offline.log) records 400 rejected mutations,
  including every operand and prediction, the four table words, the
  PC32 addends, all 60 LSDA sites, the two leaf frames, missing decoder
  counterparts, wrong GOT and location, a swapped pair and a foreign
  executable. The [comparison](comparison.json) concerns only the
  pending foundation records. No new boundary, first-party credit,
  whole-ELF equivalence or component completion follows.

## Reproduce

Use the project root and the authenticated node file. Python 3.12,
Capstone 5.0.7 and NumPy are sufficient for offline checking.
The full build also needs the pinned toolchain, GNU patch, native build
dependencies and a populated offline Cargo cache.

```sh
P=research/work-items/RE-009-i3910-envelope-link
(cd "$P" && sha256sum -c --quiet MANIFEST.sha256)
python3 -B "$P/verify_tx.py" --legacy
python3 -B "$P/verify_tx.py" "$P/repeat" --positive-only
python3 -B "$P/shape_tx.py" | cmp - "$P/shape.log"
python3 -B "$P/export_tx.py" | cmp - "$P/export.log"
mkdir -p work
bash "$P/replay.sh" work/reader-envelope
```

The full script checks the pinned base graph, stages a private tree
and builds the five profiles with independent empty LLD caches. It
compares the reference export and placements byte for byte. The
`--positive-only` option on a separate new work directory repeats
just the winning link. `--capture` repeats extraction against an
existing complete matrix. For the recorded runs, `NATIVE_DIR` supplied
the two previously built static libraries whose hashes appear in
[build.log](build.log). The cold run used a new release target. The
matrix used `RELEASE_CACHE` pointing to that target and a new source
directory. Both variables can be omitted to build locally. No captured
or freshly linked reader execution is needed.
