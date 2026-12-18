# RE-010 #3925 | Vault and SubAccountTracker JSON reader placement

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f9c2f9dc7a. Can the 350 relocation fields of both StrRead readers
be recovered with both bodies hidden at the same time? This upgrades the existing
RE-001-node115-l1-vault-json comparison in fp-vaults. No additional
physical coverage, helper registrations or gate change.

## Reproduce

Run from repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2). Static only. No target
or harness execution. Use a fresh work/l1-vault-json152.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-tracker-json
base=research/work-items/RE-001-node115-l1-vault-json
for d in "$p" "$base"; do (cd "$d" && sha256sum -c MANIFEST.sha256); done
bash "$base/build.sh"
python3 "$p/check.py" >work/l1-vault-json152/placement.log
cmp "$p/offline.log" work/l1-vault-json152/placement.log
```

The MIT state-json-readers harness derives the tracker in harness/l/src/exch.rs
and Vault in harness/l/src/trackers.rs without default_lockup. The predecessor build uses serde_json 1.0.152,
12 library codegen units, release ThinLTO, overflow checks, v0 mangling,
saved objects and locked offline dependencies. Two independent builds
agree on both complete reader bodies, symbol-bearing relocation records,
object unwind records, dispatch labels and 23 selected helper comparisons. Use --write for records.json
and placed.bin (vault- prefix for Vault), then --register and make catalogue to replay registration.

The predecessor's standalone readers.py reported a comparison.json
snapshot mismatch here. The two builds and its controls agreed before
that check. Symbol identifiers differ across build paths, as do source
lengths in location records. This replay compares the prior numeric
relocations, source and target text, destination sites and unwind record.
It reruns the predecessor's data validation after placement. When comparing
destination records it ignores crate disambiguators on method names and
the length word of compiled source paths. Source suffix, line, column
and target path digest still agree. No earlier file is changed.

## Observations and placement hypotheses

All addresses are ELF VAs, ends exclusive. Each prediction reads the ELF
with both FDE bodies zeroed. The choice of constraints was informed by
the earlier observations, so this is a placement replay on a known image.

### SubAccountTracker

Direct calls at 0x1d6de35
and 0x1d82213 reach the .text FDE 0x1f368f0..0x1f37f1f. Object bytes
match 5289/5679 raw and all 5275 outside 44 PLT32, 30 PC32 and 27
GOTPCREL fields. Each zero field receives destination minus operand VA
minus four. The result matches all 5679 bytes without masks. Both the
masked and placed text have one hit. CFI and 39 LSDA sites agree through
the prior unwind comparator. No separate metadata byte credit.

check.py resolves the following 41 bindings.
records.json keys them by first object operand offset and retains every
field, candidate caller list and selected address.

* 24 bindings use the first occurrences of distinct direct-call and RIP
  references in SubAccount reader 0x1f70680. The analogous MessagePack
  tracker 0x18c1e80 supplies the vector constant, memcpy and two drops.
  These order correspondences are hypotheses for this build.
* The 984-byte helper has one masked FDE hit, 0x1e37a20. Its two
  hashbrown locations and 229-byte cleanup identify three more bindings.
  Requiring the cleanup edge selects 0x1db0910 and 0x1d978e0 from nine
  and five candidates. The former also reaches 0x1d93ab0.
* The 687-byte map helper has four masked candidates and the 85-byte
  cleanup has 43. After erasure, exactly one in each group has zero
  remaining direct callers, 0x1e31a30 and 0x1d95500. The scan considers
  every .text E8 and requires an instruction boundary decoded from an
  enclosing FDE. This heuristic does not cover indirect references,
  non-FDE code or all possible control flow.
* Five pooled key/description runs and five Expected vtables qualify.
  Nearest to the corresponding SubAccount references are descriptor
  0x6420478 and table 0x64262b0. The descriptor points just past the
  two keys. The method at slot +24 is 0x2773170 and references
  `struct SubAccountTracker`. The table header has zero drop and size,
  alignment one. These references do not prove whole-vtable identity.

### Vault

The callers at 0x1dba750 and 0x1de63f0 reach the .text FDE
0x1ec1710..0x1ec4453 at 0x1dba7e1 and 0x1de66a3 respectively.
The unplaced build matches 10663/11587 bytes raw and 10591/10591
outside 121 PLT32, 98 PC32 and 30 GOTPCREL fields. The same formula
places all 249 fields from 64 bindings. The result matches 11587/11587
without masks and has one .text hit, as does the masked object.
The CFI comparison and all 68 LSDA sites agree. vault-records.json
preserves the operand offsets, destinations, caller sets and table labels.

* SubAccount 0x1f70680 supplies 28 shared references. The caller
  0x1de63f0 supplies memcpy and selects the Vault drop 0x1daafc0.
  MessagePack Vault 0x1aec430 supplies two B-tree drops and the
  four-byte name key. The unique masked VaultRelationship reader
  0x1ed3f10 supplies dying_next. The bool and f64 decoders share
  peek_error with SubAccount. The sequence helpers share both the
  element check and the corresponding decoder. The Duration sequence
  helper references the unique invalid Duration literal and selects
  the corresponding error helper.
* Residual direct callers distinguish the field visitor, map cleanup,
  status sequence and result cleanup. Among 2, 32, 6 and 3 candidates
  respectively, only 0x2860430, 0x1db7bf0, 0x1d70ce0 and 0x1db7780
  have no remaining caller in the scan. The status sequence calls
  0x28bb610, one of 13 masked status matches.
* Two destination hypotheses use observed helper sizes. Only one
  316-byte FDE references peek_error, parse_str and peek_invalid_type.
  Only one 1736-byte FDE references both peek_error and the user-state
  B-tree drop. These select 0x1e3e040 and 0x2d62670. Their rebuilt
  bodies are 317 and 2558 bytes, so neither helper earns match credit.
* The shared one-byte s ends a consecutive run of twelve keys directly
  preceding the description at 0x5d1e85. A unique RELATIVE points there
  from 0x6420048. Of five qualifying Expected vtables referencing the
  pooled struct Vault string, 0x6425490 is nearest the SubAccount table.
  Its method is 0x292cf30. The dispatch object emits 14 PC32 entries.
  For each four-byte-aligned .rodata base the checker compares signed
  words relative to that base against reader VA plus object addend
  minus entry offset. Only 0x5d0cb0 satisfies all labels.

## Controls and gaps

The checker rejects a shifted body, truncation, low-bit corruption at
each byte and a perturbation to each placed field. For each residual field, only its predicted
destination passes across 47 tracker or 43 Vault alternatives including
the prediction. The first control build restores default_lockup and
changes a tracker key. Vault shrinks to 11514 bytes. The 5679-byte
tracker still passes a masked text check but references the wrong key.
offline.log captures the checks and hashes. Shared references and
locality are inferred from this image. The earlier helpers.tsv still
has unequal peek_error and parse_str extents and an unresolved allocator.
Original build partition, transitive calls, dynamic providers, whole
component ownership and behavior remain open. The SubAccount
reader remains 3956 vs 3958 bytes. Next investigate its cleanup tail
and the unequal DateTime and L1Map helper extents.
