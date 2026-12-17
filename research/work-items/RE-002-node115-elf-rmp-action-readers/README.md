# RE-002 #3929 · Rebuild the MessagePack readers of vote and admin action variants

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR-04. [The packet before](../RE-002-node115-elf-rmp-message-readers/) left
most enum variants with named fields, and structs of known field names but
unsettled field types. Which field types give the code of #115?

## Evidence

Change types: non-ui

Proof of change: [16 structs and 29 enum variants](types/src/action.rs) are
independent Rust on vendored crates. [Replay](replay.py) matches 244 complete
FDEs, 752,489 bytes, that had no match before. All 705,729 bytes outside
relocation fields agree, and 707,316 bytes are equal before placement.

| Function, not matched before | FDEs | Bytes |
| --- | ---: | ---: |
| `any_inner` for an enum variant | 66 | 395,781 |
| `any_inner` for a struct | 44 | 308,799 |
| `visit_seq` for fields given as bytes | 59 | 36,982 |
| Field names given as bytes | 15 | 3,918 |
| Readers of unit enums and of fields | 45 | 5,414 |
| Drop functions | 15 | 1,595 |

The records hold 2,732 more FDEs of the same build. Other packets match them,
or they are support code without a type of ours.

What the code shows:

* `VoteGlobalAction` has 134 tags and `SetBole` 20, both in 240 bytes.
  `OutcomeDeployOperation` and `ValidatorL1VoteAction` take 176 bytes and keep
  the tag in the unused capacities of a vector or string.
* `SetBole`, `EvmEscrowLimits`, `SubBuilder`, `OrderBuilderInfo`, `BoleAction`
  and some others reject unknown fields. `VoteGlobalAction` skips them.
* Many fields are newtypes inside newtypes, up to three. Each one is visible as
  one more copy of the value. This also holds for lists: `RawMarginTable` calls
  its list reader through a newtype.
* An absent field that is no error is an `Option` in most structs.
* Readers are called directly and never through the GOT, unlike generic
  functions that are never inlined. So one library holds all of them here.

How the field types were found: names, order and called readers come from #115.
A search then compiled forms that differ in one field (one more newtype,
`Option`, element alignment, unknown fields rejected) and kept the closest. Only
forms with the complete code of #115 are in the source.

How the match is constrained: as in
[the packet before](../RE-002-node115-elf-rmp-message-readers/README.md). Three
of the 244 FDEs are accepted through a function of #115 that calls them and
states the name of the struct.

Not matched: more than 80 further structs and variants with known field names, such as
`SetHardPolicy`, `RateLimit` and `Reserve`, and most readers of these variants
from buffered contents.

Assumptions: `New` is a newtype of unknown name. `Map` and `List` fields, and
variants named `V` and a number, only have the size and drop form of the real
types. `E4` and others state the number of variants of a unit enum. Two forms
with the same code cannot be told apart, such as a newtype around a string and
one around a validated string.

[Records](records.json) hold the models, matched FDEs and called addresses.
Offsets in [bodies.bin](bodies.bin) are cumulative body lengths. All addresses
are ELF VAs. No captured code was run. LSDAs are not compared. No gate change.

Test results: [Offline tests](offline.log) flip unmasked bytes, shift every
checked operand, and change each string, switch table, vtable and location of
own models of 400 bytes or more. Rust tests read variants as maps and lists, and
check unknown, missing and wrong fields.

Runtime logs: [Compilation and replay](offline.log), without the compiler
warnings of vendored crates, on Linux x86-64 with rustc 1.95.0, Python 3.12.3
and pyelftools 0.33. Only synthetic Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-rmp-action-readers
for d in work/rmpa-{a,b}; do bash "$p/build.sh" "$d"; done
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/rmpa-test
python3 -B "$p/replay.py" work/rmpa-{a,b}
python3 -B -m unittest -v tests/test_elf_rmp_action_readers_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
