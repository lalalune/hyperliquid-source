# RE-001 #3929 · The Vault reader reached from 0x1afa960 and 0x27b6c90

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Source and catalogue reference
`98d0f78a7f959328ee3a5d6ad99f937f9ea966dc`. Static only. No gate change.

## Evidence

The tuple visitor at 0x1afa960 calls 0x1aec430 at 0x1afae12.
The map visitor at 0x27b6c90 calls it at 0x27b6dc7. The inherited graph
has no other direct incoming edges or non-GOT slots. The two paths
reach the same full FDE at 0x1aec430..0x1af01a2. See the
[call bytes, edges and prior allocations](inventory.log).

The compiled MessagePack any_inner for Vault is identical before
relocation to the [0x498ca00 build](../RE-001-node115-l1-vault-lockup/README.md).
The two copies use different dispatch tables and descriptions. Here,
0x641ceb0 points to `struct Vault with 13 elements` and the method at
0x641ce90 + 24 resolves to 0x5c4f180. Four bases at offsets 0, 900,
972 and 1872 in the table at 0x560690 resolve all 482 signed entries
to the same instruction offsets as the peer. The relationship reader
at 0x1994cc0 is used at +4043 and +11810. References to lockup_duration
at 0x5c8793 occur at +7251 and +12568, with a call to the Duration
missing-field specialization at +7269. Offsets denote operand starts.

## Implementation and comparison

[build.sh](build.sh) removes the default from the Vault duration in
a scratch copy of the [MIT harness](../RE-001-node115-foundation-seqmap-json-visitors/README.md).
Two independent clean builds agree. The unmodified
[tracker build](../RE-001-node115-l1-tracker-bytes/README.md) instead
gives 15,700 bytes and invalid_length arguments 0 through 7 and 10.
The required duration adds 8. This is evidence for the required field
in both compiled readers. Original crate layout and runtime behavior
outside these paths remain inferred.

The [comparison](comparison.json) retains both target and compiler
bytes, negative build, displacement fields, target data, peer mapping
and unwind result. Of 15,730 bytes, 14,837 are equal raw and all
14,782 outside relocations match. Only four-byte PC32 (109), PLT32 (93)
and GOTPCREL (35) fields are masked. The verifier checks addends,
66 destination bindings, table arms, GOT and import targets and the
unwind comparator including 47 LSDA sites. Altering any one displacement
moves its destination despite passing the mask. Four bit flips outside
those fields fail. Location suffixes and coordinates agree while path
prefixes differ.

[callees.py](callees.py) also verifies both SubAccountTracker readers
and ten direct helper bodies in this same build. Of the 41 Vault
helper FDEs reached by direct or resolved GOT edges, 40 match outside
their own relocation fields, including both field visitors and the
missing-field reader. The native allocator at 0x635de30 is unresolved
in the compiler objects. [helpers.tsv](helpers.tsv) distinguishes
these results from earlier registrations. Their unplaced bytes and
masks are in [helpers.json](helpers.json). Helper operands, helper
exception metadata, final placement and whole-ELF identity remain open.

## Allocation

Apply the [one-row delta](delta.tsv) after the
[tracker inventory](../RE-001-node115-l1-tracker-bytes/README.md)
and remove 0x1aec430 from its residuals. The two distinct Vault FDEs
each count once under vaults for the inlined derive. Existing caller
and helper registrations stay unchanged. The typed proposal of 200
now has 67 raw, 123 relocation-only and 10 open, with 179 also in the
vaults allocation. The latter is 260, with 125 raw, 134 relocation-only
and 0x366a620 open. The other seven proposals are unchanged. Combined
there are 8,556 allocations, 1,979 raw, 6,460 relocation-only, 19 failed
and 98 open. Unreviewed shared ownership and indirect calls prevent a
final denominator. Next test whether the larger JSON decoder at
0x3feb630 also uses this map cleanup.

## Replay

Linux x86-64, rustc 1.95.0 release ThinLTO, overflow checks enabled,
16 codegen units, v0 names, no-op linker. The pinned harness uses
serde 1.0.229, rmp-serde 1.3.0, indexmap 2.7.1 and hashbrown 0.15.2.
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. From repository
root with pinned Git history. No node, visor or probe execution.

```sh
p=research/work-items/RE-001-node115-l1-vault-twin
bash research/work-items/RE-001-node115-l1-tracker-bytes/build.sh
bash "$p/build.sh"
python3 "$p/twin.py" >work/twin.log
cmp "$p/offline.log" work/twin.log
python3 "$p/callees.py" >work/twin-helpers.log
cmp "$p/helpers.log" work/twin-helpers.log
python3 "$p/closure.py" >work/twin-inventory.log
cmp "$p/inventory.log" work/twin-inventory.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_twin.py"
make catalogue
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_vaults_mapped_inventory_115.py
make verify catalogue-check reproduce
```
