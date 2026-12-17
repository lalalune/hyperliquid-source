# RE-002 · VoteGlobalAction and UserState reader methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two [HSE3 candidates](../RE-002-i3929-harness-same-extent-wave3/)
have the right extent and relocation layout but differ at one literal each.
The [MessagePack reader](../RE-002-node115-elf-rmp-message-readers/)
emits unmodified STT_FUNC sections with the correct immediates. Preserve
the old IDs, raw comparisons and earlier negative results.

| Complete FDE | Compiler role | Offset and byte change | Old equal | New equal | Outside relocations |
| --- | --- | --- | ---: | ---: | ---: |
| `0x17b68a0` | rmp-serde deserialize_enum for VoteGlobalAction | 365, 1 → 134 | 378/413 | 379/413 | 377/377 |
| `0x28bb200` | Serde visit_u8 for UserState | 107, 60 → 36 | 102/121 | 103/121 | 101/101 |

Both remain partial. The 14 ELF relocation fields retain the compiler's
four-byte placeholders. All 478 other bytes match, with 482/534 raw
equal. No mask or linker substitution contributes to that count.

## Distinguishing equivalent compiler templates

The verifier examines every same-length FDE in .text and records all
qualifying starts. Other copies are witnesses with no new credit. Their
addresses are used only to check identity after the compiler comparison.

* The 413-byte method has two direct visit_enum calls. At offsets 213
  and 303 its compiler symbols distinguish VariantAccess and
  UnitVariantAccess. At `0x17b68a0` the calls go to `0x2871710` and
  `0x2870370`. At the second qualifying copy `0x478ea40` they go to
  `0x534f7a0` and `0x5352b70`. Verify each complete 5,114-byte and
  5,016-byte destination against the [global vote](../RE-008-alt-global-votes/)
  and [action](../RE-010-alt-action-deserializers/) named compiler
  records. Both copies read the 27-byte short-buffer message. The
  fresh source bytes also agree with action model 86.
* The 121-byte method references a Serde Expected table. At
  `0x28bb200`, the operand at 35 reaches `0x643c3f8`. The RELATIVE
  entry at +24 points to `0x292cd10`. For `0x43f95b0` and `0x44a7b90`
  the table is `0x6489740` with method `0x44dc950`. Compare the complete
  [formatter](../RE-001-node115-first-party-byte-census/) code at
  each destination, including its reference to the 16-byte
  `struct UserState` at `0x456830`. The compiler object independently
  names UserState in the Expected method relocation. Reader model 585
  emits the same candidate. A shared struct name alone cannot establish
  the full schema or crate graph.

## Replay

Use Rust 1.95.0 and Python with pyelftools. The [offline log](offline.log)
includes the independent build digests, both bounded replays and the full
reader archive replay. The harness uses vendored dependencies. No node
execution is required.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-enum-and-user-visitor
r=research/work-items/RE-002-node115-elf-rmp-message-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
a=$(mktemp -d)
b=$(mktemp -d)
for root in "$a" "$b"
do
  CARGO_BUILD_JOBS=2 bash "$r/build.sh" "$root"
  python3 -B "$p/rebuild.py" --objects "$root/objects"
done
python3 -B "$r/replay.py" "$a" "$b"
```

[Comparison results](comparison.json) include all 358 same-length
compiler trials. The verifier rejects all 478 single-bit changes at
literal positions, four shifted starts and 14 omitted fields.
