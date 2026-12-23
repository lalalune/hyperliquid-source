# RE-001 #3929 · ABCI root visitors and the eight component inventories

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, ends exclusive. Static analysis only. Registry snapshot
`0e349ffbaf9ba337748455eec6ee14020a84b1ad` plus the
[leaf receivers](../RE-001-node115-leaf-receivers/) and this increment.
All three inputs are pinned independently of current main.

## Evidence

The [earlier field loops](../RE-009-node115-abci-field-loops/) left two
other copies with different bindings. The leaf descriptor at 0x648a270
also had an uncovered user. Searching FDEs of at least 600 bytes for
the two RBX-relative dispatches and the R13 decrement found 22 hits.
[Stack recovery](slots.py) verifies the field order of 16 uncovered
bodies from the actual receiver and RIP-relative address calculations.
This instruction filter can miss other register allocations and loop forms.
[Recovered offsets](slots.log) use decimal byte offsets and hex descriptor VAs.

* Hash entry 0x269a1b0 calls 0x2b7f5b0 at 0x269a7f4. The two entries
  0x4e34320 and 0x4e34ce0 call 0x54423c0 at 0x4e34964 and 0x4e35324.
  Each root loads its first descriptor at +12. Tables 0x644b2d0 and
  0x64a8160 share the visitor 0x3d2a000 and initializer 0x3d29f50.
  The visitor reaches 0x3ddbda0 at 0x3d2a515. See also the
  [capture analysis](../RE-009-node115-locus-context-root-captures/).
  Count the three unbuilt parents as open ABCI functions. The parallel
  launchers need separate ownership and implementation work.
* 0x3d2a039 loads 0x64793d0. Its 1520-byte receiver dispatches through
  0x3bca370. The load at 0x3bca38a selects 0x6475958 and its 864-byte
  receiver at 0x3d1cac0. At 0x3d1cbf8 that loop selects 0x6478440 and
  0x3b84370. The two 14-field visitors share initializer 0x3bca2d0.
* 0x3715122 in 0x3714e60 selects descriptor 0x6469d00 for a 184-byte
  receiver. Its 11-slot method 0x4426b20 loads 0x648a270 at 0x4426c12.
  Index 9 passes receiver +96. A missing slot calls +32 (0x459c7e0)
  at 0x4426dff before the +24 visit (0x459ca50) at 0x4426dda.
  This identifies the outer ABCI dispatch. It does not determine
  the storage mode of a particular Bytes payload in 0x44dd420.
* 0x59689e0 calls 0x5206da0 and 0x5206e20 at +268 and +296.
  0x5442716 selects 0x64a8520, whose visit and initializer are
  0x566ff20 and 0x566fe80. Masking alone admits 0x2607240 and
  0x2a1ac50 respectively. Requiring the destination of every operand
  leaves each upper copy unique. Three more visitors each appear
  in two parent descriptors. Count one function per disjoint extent.

[Parent references](parents.json), [receiver layouts](layout.json) and
[dispatch.tsv](dispatch.tsv) give 226 fields, 159 distinct child descriptors
and 554 visit, initialize and non-null drop edges. 342 physical starts across
callers, visitors, constructors and child methods split into 259 ABCI, four
foundation, 63 rust-core, five rust-alloc, six vendored and five unassigned
drops. The last five are 0x3d11ee0, 0x3d115f0, 0x44e13c0, 0x44e2170
and 0x56359d0. No implicit ownership credit for sharing a table.

## Implementation and comparison

[rebuild.py](rebuild.py) generates Rust structs in physical field order
and calls the repository's independently authored nested try_for_each model
in recovered visit order. Opaque types preserve field size, alignment and
drop presence. Local tags distinguish descriptors. They do not identify
the original source types. The compiler chooses code, registers and layout
of temporaries. Only the individual visitor and constructor bodies are
compared. The delegated child stubs are outside those comparisons.

The two small-payload copies and fourteen larger ones use the settings
in [offline.log](offline.log). Each group includes at most one visitor per
field count. Combining all larger visitors outlined shared loops for eight
of them (0x3bca370 was 760 vs 1067 bytes). Forcing inline gave 1056 there.
Neither experiment earns credit. The successful settings are probe choices.

[Unplaced object bytes](bodies.bin) and [records](census.json) cover 16
new Rust STT_FUNCs with full FDE extents. 15,933 of 16,753 bytes agree raw.
All 15,913 fixed bytes agree. The only masks are 182 PC32 descriptor
references and 28 PLT32 calls, four bytes each with addend −4.
The latter target the option drop 0x41c70d0 and _Unwind_Resume at
0x63f0a50. Every reference has its target checked before placement.
Placement uses the node's addresses and gives no independent raw credit.
The effective CFI and 293 LSDA bytes agree. The objects at 0x4307310
and 0x4504270 have four extra zero CFI bytes each. Personality binding
to 0x5cad7b0 remains open on 14 bodies.

Sixteen already registered constructors have 2,298 raw-equal bytes of
2,424, all 2,296 fixed bytes equal, 32 allocator GOT fields and no unwind
difference. No new windows for those. Rebuilds reject reversed first fields,
a changed opcode, shortened extent, each single-bit operand redirect and
a same-layout descriptor replacement. The logs and binary comparisons
are deterministic in the recorded environment.

## One unregistered shared drop resolved separately

[optional.rs](optional.rs) uses the [token annotation model](../RE-004-token-annotation-115/)
unchanged. The 344-byte receiver of 0x3d1d470 has its last projection
at +128. Descriptor 0x64785d0 has size 112, alignment 8, drop 0x3d115f0.
Those offsets also occur in the setter at 0x3c4a260. An absent annotation
(first word 1<<63) returns at +11. Every other first word takes the
no-overflow branch at +5 to 0x3d0bff0. The three setter cleanups
0x3c4a51a, 0x3c4a543, 0x3c4a572 call exactly that copy.

[Comparison](optional.log) covers the 12-byte wrapper (8 raw and fixed,
one PLT32 field at +7) and 189-byte inner drop (169 raw and fixed, five
GOTPCRELs to the sdallocx slot 0x64df4a0). All fields are four bytes with
addend −4. Both FDEs agree. The inner body has 24 hits even after
binding allocator references. A redirect to another such hit fails the
wrapper binding. In the independent ThinLTO library both the exported
inner pointer and the wrapper branch select the same copy. A single-unit
rlib trial gave the same extent but tested the optional string with jle,
moving the third allocator field from +75 to +70. It gets no credit.

The [typed visitor](typed.py) substitutes that actual Option for the opaque
field in the 344-byte receiver. One codegen unit and inline threshold 50
reproduce the entire 1,003-byte unplaced visitor including its PC32 field
at +346. Its object table has the 12-byte drop wrapper and the wrapper
references the annotation destructor. The inner destructor differs in
that build ([negative record](typed.log)). The 16-unit comparison above
is separate. No single build closes all three bodies.

Infer an optional annotation at +128. Other Rust types can have identical
layout and destruction. The five unassigned table drops above refer to
the registry snapshot. This replay resolves one as shared drop glue,
leaving four to study. No shared drop is registered as first-party ABCI.

## Provisional inventory

[members.tsv](members.tsv) lists every proposed member once with its
comparison and evidence identifier. [inventory.py](inventory.py) replays the
leaf roster, refreshes the eight components and emits the full direct edge,
relative pointer, entry, Location and literal records under work/. The
[inventory log](inventory.log) pins that output. The last table in the log
reports function count, bytes, external unregistered starts, unresolved
references and indirect sites before the status split. Raw includes the
1,010 rows flagged for possible prior placement. Prior-only and unequal
extents earn no fresh aligned credit.

| Component | Proposed | Raw | Relocation only | Prior only | Unequal extent | Placement only | Open |
|---|---:|---:|---:|---:|---:|---:|---:|
| Foundation | 6245 | 268 | 5856 | 1 | 11 | 0 | 109 |
| Serialization | 192 | 188 | 4 | 0 | 0 | 0 | 0 |
| Storage | 128 | 39 | 89 | 0 | 0 | 0 | 0 |
| Transport | 252 | 91 | 149 | 2 | 5 | 0 | 5 |
| Node runtime | 836 | 216 | 564 | 16 | 2 | 1 | 37 |
| Consensus | 737 | 181 | 514 | 7 | 2 | 0 | 33 |
| ABCI | 2346 | 530 | 1795 | 0 | 3 | 1 | 17 |
| Constants | 45 | 38 | 7 | 0 | 0 | 0 | 0 |
| Total | 10781 | 1551 | 8978 | 26 | 23 | 2 | 201 |

10,529 aligned comparisons. The 1,099 external unregistered targets,
remaining indirect and data references, non-FDE code and ambiguous ownership
prevent a complete denominator claim. No gate or progress change requested.
Next resolve the other four shared drops and the parallel parent bodies.

## Reproduce

Repository root, Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools
0.33, Rust 1.95.0, Bash and Git history. Rust probes are compiled only.
Use the repository's offline inputs. Keep Python assertions enabled.

```bash
set -euo pipefail
p=research/work-items/RE-001-node115-bound-fields
w=$(mktemp -d work/fields.XXXXXX)
mkdir "$w/old" "$w/base"
git archive a2810ac4bbf66bd99ac431ceeb21d531f47a3b81 research/byte-windows{,.json} | tar -x -C "$w/old"
git archive 0e349ffbaf9ba337748455eec6ee14020a84b1ad research/byte-windows{,.json} | tar -x -C "$w/base"
python3 -B "$p/slots.py" | diff -u "$p/slots.log" -
for i in a b; do
    python3 -B "$p/rebuild.py" | diff -u "$p/offline.log" -
    bash research/work-items/RE-001-node115-driver-timing/build.sh "$w/timing-$i" "$w/deps-$i"
    python3 -B "$p/typed.py" "$w/deps-$i" "$w/typed-$i" | diff -u "$p/typed.log" -
    bash "$p/optional.sh" "$w/deps-$i" "$w/optional-$i"
    python3 -B "$p/optional.py" "$w/optional-$i" | diff -u "$p/optional.log" -
done
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
python3 -B "$p/inventory.py" "$w/old" "$w/base" "$w/out" | diff -u "$p/inventory.log" -
for f in members.tsv dispatch.tsv; do cmp "$w/out/$f" "$p/$f"; done
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
python3 -B -m pytest -q tests/test_fde_extents.py tests/test_register_census_delta.py tests/test_byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Initial generation uses rebuild.py --write and register.py --register
before make catalogue. Registration uses register_census_delta and keeps
14 method records (14,911 bytes) in fp-abci.json. The two upper copies
0x5206e20 and 0x566ff20 already have the same full extents and target
hashes in exact-copies-differing-callees.json on 2a6a845603. The check
retains the existing node115-dcopy IDs. The historical inventory uses
the 16 local comparisons. Count each start once across both sources.

Replayed 2026-12-22 on main 5dd6df40f5. rebuild.py wraps the shared require
helper because it now accepts only str messages and the field-loop checker
passes tuples. Output is unchanged. Both visitors and drops were rebuilt from
source in that replay. The pinned inventory was not regenerated.
