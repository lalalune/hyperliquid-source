# RE-012 #3921: close spot-response collection relocations

Component: info-api account response dependency closure. Target: Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (coordinator/w10).
Independent MIT analysis and controls; licensed Rust alloc code is reused
through the pinned compiler, with its original licensing unchanged.
No target execution, networking, registry edits or gate changes.

## Bounded gap

The earlier spot-float-insert commit `efce76cfec0d241b616393b80ea33bfd9a19c40f`
closed the parent insertion, leaving its collection helpers open. Its packet
is absent from this refreshed snapshot, but all twelve pinned inputs still
match; no input drift repair was needed. This packet does not repeat that
insertion comparison. It closes three separate complete helper comparisons:

| ELF VA extent | Function | Bytes |
| --- | --- | ---: |
| `0x2367cc0..0x2367f41` | tree iterator to Vec | 641 |
| `0x23b8320..0x23b84ad` | Vec iterator to BTreeMap | 397 |
| `0x24ba5f0..0x24ba6fa` | VecDeque insertion | 266 |

The existing foundation-map-float packet supplies the MIT source harness and
observed bindings, but its replay masks relocation fields. The current
`dep-rust-alloc-01.json` records still use those unplaced compiler bodies.
This packet rebuilds actual ET_REL functions, checks every relocation record,
validates named call targets and data bindings, and places all 29 operands.
The unlinked bodies match 1,196/1,304 bytes; placement resolves the remaining
108 differing bytes. The entire 1,304 bytes then compare without masks. This is explicit placement
of compiler output, not equality of an unmodified linked executable or blind
recovery of linker layout. No target instruction bytes are transplanted.
These are **alloc dependency** functions, not recovered first-party info-api
functions. No new interval coverage or full-component identity is claimed.

## Evidence and assumptions

`bindings.json` is a compact attributed selection from the original
foundation-map-float records; `inputs.json` pins that original file and its
source/build inputs. `observations.txt` retains newly read original bytes,
FDE records, branches, calls and caller operands. All coordinates are unrebased
ELF VAs, mapped through PT_LOAD segments. Replay checks complete decoding and
internal branch destinations against instruction boundaries.

The spot producer's call at `0x296c1f2` reaches `0x2dbeb50`. That insertion
calls these helpers through operands at parent offsets 202, 476 and 589.
The producer and insertion FDE extents are checked. This establishes a real
account-response dependency path; it does not transfer their ownership.
Current catalogue and sharded registry were inspected; the seed catalogue has
no inferred address seeds. Prior account-links, subaccount-reader and
spot-float-insert work was checked for overlap.

Actual object relocation kinds, offsets, addends and compiler symbol names
must match the retained records. The comparator applies only
`destination + addend - relocation_address` to four-byte fields. GOT bindings
are checked against target R_X86_64_RELATIVE addends; direct helpers have
complete FDE and body-hash checks. `_Unwind_Resume` is resolved through its
PLT/GOT dynamic symbol. The insertion's panic literal and Location are checked
in both the object and target, including filename relocation and source line
2431:9. There are no normalization masks or source-location substitutions.

Bounded behavior controls use valid owned Rust collections. They cover all
insertion indices for lengths 0..32 across 40 rotations, bit-preserving NaNs,
negative zero and infinity, out-of-range rejection without mutation, empty
tree collection, unsigned key extremes, sorting and duplicate replacement.
They run independently authored code and the licensed sysroot only; they are
not differential execution of the captured node. Allocation exhaustion and
arbitrary corrupted native pointers are not modeled.

## Replay

From repository root, with the offline Cargo cache, rustc 1.95.0, GNU binutils,
Python 3, Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-rebuild-spot-collections/replay.py
(cd research/work-items/RE-012-i3921-info-api-rebuild-spot-collections && sha256sum -c MANIFEST.sha256)
```

No arguments or tracked-file writes are required. Fresh build directories go
under ignored `work/`. The existing foundation harness is copied there with
absolute dependency paths and the previously validated `build.lock`; no
existing manifest or lockfile is changed. Cargo uses `--offline --locked -j2`.
The unchanged float recipe builds twice with Rust 1.95.0, opt-level 3,
overflow checks, 16 codegen units, PIC and ThinLTO. Both unlinked and placed
body hashes, relocation geometry and tool versions are in `comparison.json`.
Only the three authored controls execute. Each build rejects 1,304 byte flips,
29 shifted relocation destinations and six shifted boundaries.

## Validation and remaining gaps

See `validation.txt` for exact outcomes and the initial failed selector check.
`make reproduce` passes for both inventories. `make doctor` passes;
`make verify` fails on the pre-existing packet digest mismatch for
`src/clearinghouse/src/margin_tiers.rs`. That out-of-scope file and its evidence
are untouched. Full suite and catalogue remain coordinator-owned.

The transitive graph is still open. In particular, the retained tree iterator
at `0x24465c0` has a different control-flow order in this build recipe; the
underlying vector collection at `0x236bbf0` has 436 source bytes versus 545
target bytes. These prior negative results are retained in `bindings.json`.
The target helper bodies are authenticated here; their prior source hashes
are not new fresh-build identity claims. Allocator, deeper helpers, LSDA/CIE,
unwind behavior, native layout integration and whole-ELF equality remain
unproved. Next resolve that unequal-extent vector collector with a correctly
typed compiler instantiation before claiming transitive collection closure.
