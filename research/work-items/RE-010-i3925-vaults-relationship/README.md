# RE-010 #3925 Vault relationship writers

Vaults, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 432db8c937 with the RE-010-i3925-vaults-records and vec-placement
packets. Independent Rust from the MIT Vault harness with the bn patch
series. Static analysis only. No executable under study was run.

## Evidence

Can separate child-vault serializers distinguish the BTreeSet collectors
used by VaultRelationship? All addresses below are ELF VAs. Each writer
is a complete .text FDE. Owned Vec bodies are 1882 bytes and borrowed
bodies are 798 bytes. records.json gives exclusive ends, call sites,
literal choices, symbols, relocations, control counts and raw results.

| Vault call site | Field writer | Other caller FDE | Collector | Decoder visit_map |
|---|---|---|---|---|
| 0x28b9c41 | 0x293c870 | 0x2768e70 | 0x2236530 | 0x2862730 |
| 0x28ba0a6 | 0x293f740 | 0x27690d0 | 0x2250100 | 0x2862730 |
| 0x44a6cd9 | 0x44f5fb0 | 0x46d8280 | 0x4161ca0 | 0x4444750 |
| 0x44a696e | 0x44f8060 | 0x46d80d0 | 0x416bc40 | 0x4444750 |
| 0x4d7e889 | 0x4e0e590 | 0x53cdc20 | 0x527bfb0 | 0x4d623a0 |
| 0x4d7f0ba | 0x4e0cbf0 | 0x53cde80 | 0x52a50f0 | 0x4d623a0 |

The Rust model uses a type/data tagged enum, normal and child unit
variants and a parent carrying childAddresses as BTreeSet<H160>.
The separate 596/426-byte serializers use childVaultAddresses and assets
(see RE-005-node115-delayed-action-wire/child-vault-leaves and
RE-001-i3925-vaults-rmp-serializers-wave1). Each has a single 701- or
692-byte callee, distinct from the 658-byte assets path. This predicts
the collector call for the corresponding owned or borrowed writer.
The collector must also call the selected array and string routines.
The model's field names and types are inferences from the byte agreement
and the cited evidence. Source spelling and original crate graph remain open.

The other caller supplies write_str, owned reserve and borrowed map and
array writers. Use the nearest 291-byte encoder of the same operation
to each borrowed length writer. Check all 18 map/array/string bodies
against the compiled RE-002-node115-rmp-encode-link archive. The three
visit_map routines reference type, data and VaultRelationship followed
by normalchildparent. Select the nearest childAddresses literal and the
nearest relationship followed by always_close_on_withdraw to that variant
block. These layout hypotheses were developed after target inspection.
Repeat all selections with the 153 measured operands zeroed in memory.
Both predictions agree. No measured displacement supplies its destination.

## Implementation and comparison

Two unlinked Rust bodies each have exactly three masked hits across .text.
The only masks are four-byte PC32 and PLT32 fields with addend -4.
7,469 bytes agree before placement, including 7,428/7,428 outside those
fields. Apply S + A - P to 30 literal and 123 call fields. All six
replacements are raw-equal, 8,040/8,040 bytes with no masks, each unique
in .text. Prior candidates and IDs are retained, with no new intervals.
The 24-byte CIE and 60-byte FDE match the linked Rust build after adjusting
only the CIE distance and initial location in the FDE at +4 and +8.
No LSDA or vtable operands occur here.

The checker rejects every non-slot low-bit flip, every +8 slot shift,
every +1 destination and each one-byte truncation. The 701-byte owned
collector compiled by RE-001-i3925-vaults-btreeset-collect-seq has six
masked hits. Substituting any of the five other hits in each applicable
writer passes the masked check and fails the raw check.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 (59807616e, LLVM 22.1.2). From the repository root run the build
loop in ../RE-010-i3925-vaults-records/README.md with mode bn only.
It applies time.patch, map.patch and bn.patch to the locked harness and
builds twice offline with release ThinLTO, overflow checks and save-temps.
Then run

```sh
d=research/work-items/RE-010-i3925-vaults-relationship
python3 "$d/compare_fields.py" work/bn1/out work/bn2/out > work/relationship.log
cmp "$d/offline.log" work/relationship.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate records and bytes. Use --register for the
vaults registry writer and run make catalogue.

## Limits

The bn build itself matches three reserve helpers outside their slots.
Its other direct helpers differ in length or instructions, including
1204-byte collectors versus 701 or 692. See offline.log for every pair.
Separate dependency comparisons give no extra vaults credit. The borrowed
collectors and 692-byte owned collector need independent rebuilds. Global
unwind layout, transitive call/data closure and the complete component
denominator remain open. No gate change.
