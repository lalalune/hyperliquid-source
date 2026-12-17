# RE-010 #3920 · Applying resolved per-asset caps

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 175d702521 plus this lane's sweep verifier. All addresses below are
ELF VAs, ends exclusive. MIT Rust. Static comparison only.

## Evidence

The [ownership inventory](../RE-007-node115-dex-registry-owned-inventory/inventory.tsv)
left both rows unattributed. [SetOIcaps apply](../RE-010-node115-set-oi-caps-apply/README.md)
identified the lower operation. The two functions consume already resolved
updates and select a mutable house by PDI, with the house slice and map as
the only inputs. They change the schema's per-asset table. We assign this
operation to dex-registry, leaving coin resolution and action dispatch with
their callers. This is a functional allocation. The original module of the
outer function is unknown.

| Full FDE | Calling FDE and direct call | Equal raw | Equal outside RELA |
|---|---|---:|---:|
| 0x2c44900..0x2c44c42 | 0x2c47660 at 0x2c4912b | 777/834 | 774/774 |
| 0x55a6f90..0x55a72d2 | 0x55aca20 at 0x55ae4eb and 0x55b2720 at 0x55b41eb | 782/834 | 774/774 |

The [census](census.json) and [offline log](offline.log) preserve target
hashes, every difference offset, the two object rebuilds and the full
mapping of 15 four-byte PC32, PLT32 or GOTPCREL fields per function.
One unlinked [STT_FUNC](bodies.bin) at source offset zero serves both.
Two relocation-qualified targets, zero raw-equal, zero unmatched here.
The second caller of the upper copy earns no extra credit.

At +0x186 the key is loaded from the current pair. The multiply high
and shift give asset / 10000. The comparison at +0x1a5 checks the slice
length before the 0x510 stride. The failure at +0x2e5 constructs tag
0x156. The successful path also drops that tag at +0x1c1. A qword of
2^63 at house +0x378 skips the write. Otherwise [house+0x4a0] + 0x30 is
passed to insert with the full key and value, or to remove with the key
address if the tag is zero. The option, schema and Main names are inferred.
A Box models a valid schema pointer. Ownership and validity of all other
house fields are unknown.

The 43-byte diagnostic, 32-byte vtable and 24-byte Location match before
dynamic relocation. The Location points to the same 37 path bytes at
0x434c18, line 17 column 33, constrained deliberately in the Rust input.
The vtable drop edge agrees with both error drop calls. Seven RELATIVE
addends are checked including the personality slot. The sweep verifier
places the CIE, 84-byte FDE and compares the complete 48-byte LSDA section
for each copy. Text placement using the listed bindings reproduces both
targets. This is conditional on the link map, with no original linker,
Debug implementation, allocator or personality identity claim.

## Same-build helper limits

The probe uses the production L1Map and the existing sweep's error
projection and allocator. Three inline-never adapters each compile to
a single five-byte tail jump. The verifier follows their PLT32 symbols
before measuring the actual helpers. These extra measurements add no
windows. Each pair lists lower then upper target addresses.

| Role | Rust bytes | Target VAs | Result |
|---|---:|---|---|
| remove | 750 | 0x2dcd2b0, 0x4ddda90 | lower 726/726 outside RELA, upper 613 bytes |
| borrowed tree next | 516 | 0x2391270, 0x513c740 | both 548 |
| error drop | 356 | 0x44e0810 | 842 |
| insert | 1084 | 0x2dc3ef0, 0x4dd5560 | both 1085 |
| dying_next | 958 | 0x2447830, 0x51da3a0 | both 938 |
| update map drop | 171 | 0x2c8f590, 0x562a860 | both 163/163 outside RELA |

The [separate removal build](../RE-001-node115-l1map-scalar-removal/README.md)
uses eight codegen units for the shorter extent. Same-build callee closure,
nested helper bindings, vtable bodies and whole-component identity remain
open. Next compare the extra byte in both insert bodies. No gate change.

## Reproduce

From the repository root with Python 3, pyelftools 0.33, capstone and
rustc 1.95.0 on Linux x86-64, use an initially empty dependency directory.

```sh
p=research/work-items/RE-010-dex-cap-apply
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-dex-registry-pdi-sweep/probe/Cargo.toml
python3 -uB "$p/census.py" work/caps-deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The verifier builds locked dependencies offline (-j5), then uses
rustc --emit=obj, edition 2024, opt-level 3, overflow checks, ThinLTO,
16 CGUs and save-temps. No captured code executes. Only the independent
test harness runs. It checks both map representations, empty input,
Main, assets 9999/10000/19999/20000, zero versus absence, replacement,
removal, cross-house isolation and the index-at-length panic. The two
map module tests also pass. Holding the consuming iterator next function
reachable keeps dying_next out of line. Omitting the explicit into_iter
conversion on the borrowed iterator yields 850 bytes. The earlier direct
match on the iterator enum gave 834 bytes with 480 non-field mismatches.
The verifier rejects a changed bounds branch and a missing relocation.
All 30 one-bit redirects survive masking and fail destination checks.

## Catalogue blocker during comparison

At base 175d702521 the generator rejected the shared evidence digest for
RE-007-i3916-risk-tier-by-leverage/records.json. Commit bb18b2a301 had
restored that packet after a production iterator change. Its manifest
and `python3 -B research/work-items/RE-007-i3916-risk-tier-by-leverage/verify.py`
passed, and removing just the symbol field left the old and new JSON
objects equal. The shared index still named the pre-integration digest
c6af461c62e78be2ebbbeac677ca8aa68e8ec0361d1b4fe049c78584400a4b2d.
Used tools.byte_windows_io.replace_windows with an empty window delta to
refresh that digest to 1982278376477aab94efffe35b7c7f2bca4bf9faa5d8a03201c473ca01a07019.
No risk window, evidence or code changed. The DEX registration itself uses
tools/register_census_delta.py and the fp-dex-registry shard.

## Direct insert and remove calls in the same build

Follow-up on base 0614a082f4. The first comparison above uses two
five-byte map adapters and reports a one-byte insert extent mismatch.
[The second verifier](joint.py) reuses the repository's MIT
[alternative L1Map](../RE-001-node115-alt-l1map-insert/src/l1_map.rs)
in a temporary copy of the probe and replaces both adapters with direct
method calls. It checks that each PLT32 references a single defined
STT_FUNC in another codegen unit and compares that exact symbol.
Two fresh builds for each setting reproduce all three complete bodies
together. Both parent object hashes remain unchanged. These are two
separate compiler configurations, with no inference about the original
build flags. No new windows, registry edits or gate changes.

| Codegen units | Caller | Remove (+0x106) | Insert (+0x202) |
|---|---|---|---|
| 16 | 0x2c44900 | 0x2dcd2b0, 726/750 | 0x2dc3ef0, 1033/1085 |
| 6 | 0x55a6f90 | 0x4ddda90, 594/613 | 0x4dd5560, 1040/1085 |

Fractions show unplaced equal bytes. [Joint comparison](joint.json)
retains all differences, source and target hashes and nested destinations.
All differences are inside four-byte ELF relocation fields. Every insert
has 13 fields, each remove has six. Omitting one field rejects each
body. Redirecting either caller edge to its opposite copy survives
masking and fails the link check. The 16-unit remove is too long for
the upper copy and the six-unit remove too short for the lower one.

Within each group, insert and remove reference the same from_iter
and dying_next symbols and addresses. Their binary_search_by symbols
are distinct. The initial requirement of identical symbol names failed.
Both definitions are relocation-free and equal all 289 bytes at
0x24c5280 in the lower group or 0x57f47c0 in the upper group.
This permits a shared destination. The linker mechanism is unresolved.

The two caller and four map LSDAs match in full. The first exact
FDE check failed on lower remove. That object has an 88-byte FDE
versus 84 in the node. The verifier checks the complete 63-byte CFI
suffix after the LSDA pointer plus four extra zero bytes on the object
side and records both raw FDEs. It excludes length, CIE, PC and LSDA
placement there. The other five full FDEs match after placement.
The borrowed iterator adapter, nested destinations beyond the checked
edges, constant and error type identity, and integrated linking remain
open. No claim of simultaneous closure of both groups.

After the dependency build in Reproduce, run from the root

```sh
p=research/work-items/RE-010-dex-cap-apply
python3 -uB "$p/joint.py" work/caps-deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](joint.log) includes the CFI difference and search hashes.
All flags except codegen units are as in the primary comparison.
