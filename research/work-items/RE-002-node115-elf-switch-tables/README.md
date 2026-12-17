# RE-002 #3929 · Reconstruct two enum string table layouts

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation and RR-04. At base cc9ad9dda, can the same Rust enum account
for a relocated pointer table and a table of signed offsets?

## Evidence

Change types: non-ui

Proof of change: [The Rust probe](switch.rs) builds a formatter taking
a reference to a reference for each enum. In the paired build it also
retains the Debug method that takes a single reference. For Initiator
and StreamError the two functions then share an absolute pointer table.
The single build emits offsets from the start of a read-only table.

| Source model | Signed offsets, 47 B | RELATIVE slots, 44 B | Entries per table |
| --- | ---: | ---: | ---: |
| h2 Initiator Debug | 4 | 2 | 3 |
| h2 UserError Debug | 2 | 3 | 12 |
| h2 UserError Display | 1 | 0 | 12 |
| std::io::ErrorKind Debug | 2 | 0 | 42 |
| Longer user error list | 1 | 0 | 13 |
| Shorter user error list | 1 | 0 | 11 |

[Replay](replay.py) checks all 16 FDEs and 198 length/string pairs.
The 156 signed offsets are relative to the table base even at index
one and beyond. The other 42 pointers come from dynamic RELATIVE
addends at zero-filled .data.rel.ro slots. For example, the table at
0x6400288 belongs to the method at 0x15b0c60. Six address parse errors
immediately follow the twelve stream errors. Reading up to the first
invalid string would conflate those tables. Both compiler table sizes
and the relocation count constrain the source model. Native code uses
an unchecked byte index, so the valid range depends on the caller.

Eight additional .data.rel.ro slots reference these methods. Five
have preceding words (0, 8, 8) and target an indirect Initiator formatter.
Three have (0, 1, 1) and target a direct StreamError formatter.
No header word has a dynamic relocation. These are compatible with
reference and value trait objects respectively. A null drop pointer
places them outside the non-null-drop census.

[Observations](placements.tsv) are ELF VAs decoded from the two
RIP-relative LEAs. [Records](records.json) retain the original Rust
object sections, symbol names, lengths via ASCII labels, table names,
literal VAs and whole-body comparisons. Before placement, 609 of 737
positions agree. Only PC32 fields at +9 and +20 differ, both with addend
−4. Replay applies S + A − P to the object bytes and compares
[the resulting bodies](linked.bin) without masks. Placement uses
observed addresses and does not predict global linker order.

Twelve h2 models (549 bytes) and two sysroot ErrorKind instances (94
bytes) are dependency code. The registry covers these 14 intervals with
the concurrent [FDE twin entries](../RE-001-node115-foundation-fde-twins/README.md),
whose type labels are layout representatives with unverified relocation
destinations. This packet supplies the string tables that distinguish
them and claims no additional bytes. The two other lists remain
unregistered pending stronger ownership evidence. No first-party,
whole-ELF, exact dependency version or gate claim follows.

The h2 mapping uses the ordered variants in src/proto/error.rs and
src/codec/error.rs and the Display messages of h2 0.3.27, also shared
by 0.4.11. The offline 0.3.27 crate SHA-256 is
`0beca50380b1fc32983fc1cb4587bfa4bb9e78fc259aad4a0032d2080309222d`.
See [h2 MIT terms](LICENSE-h2). The probe independently implements
the formatter calls. Rust std output retains MIT OR Apache-2.0 terms.

Test results: [Offline log](offline.log) covers two builds per configuration
and five tests including a same-length permutation, a shifted table,
redirected and missing RELATIVE slots, and a damaged length.

Runtime logs: [Linux x86-64 static comparison](offline.log). No target
or probe execution. Only the pinned rustc sysroot is required to compile.

## Replay from the repository root

```bash
p=research/work-items/RE-002-node115-elf-switch-tables
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
bash "$p/build.sh"
python3 -B -m unittest -v tests/test_elf_switch_tables_115.py
```

The optional --write argument to build.sh regenerates records.json and
linked.bin. Saved object extraction requires pyelftools 0.33.
