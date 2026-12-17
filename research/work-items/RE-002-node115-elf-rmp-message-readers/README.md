# RE-002 #3929 · Rebuild more MessagePack readers, with the types of their fields

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR-04. [The first packet](../RE-002-node115-elf-rmp-struct-readers/) left
quantities, lists and maps as opaque `Read` fields, and only held structs with
a known JSON reader. Which types do those fields have, and which other structs
does #115 read from MessagePack?

## Evidence

Change types: non-ui

Proof of change: [27 more structs](types/src/message.rs) and
[those of the first packet](types/src/list.rs) with named field types are
independent Rust on vendored crates. [Replay](replay.py) matches 301 complete
FDEs, 480,276 bytes, that had no match before. All 449,592 bytes outside
relocation fields agree, and 450,702 bytes are equal before placement.

| Function, not matched before | FDEs | Bytes |
| --- | ---: | ---: |
| `any_inner` for a struct | 62 | 327,311 |
| `any_inner` for an enum variant | 6 | 31,713 |
| `next_key` for a struct | 24 | 46,335 |
| Field names given as bytes | 107 | 31,914 |
| `visit_seq` for a struct given as bytes | 53 | 20,086 |
| Readers from buffered contents | 8 | 19,380 |
| Other visitor methods, drops | 41 | 3,537 |

The records hold 4,596 more FDEs of the same build. Other packets match them, or
they are support code without a type of ours.

What the code shows:

* Quantities are named newtypes. Their readers take the name as an argument,
  and the struct readers pass `Wei`, `Ntl`, `UsdcNtl`, `Sz`, `Px`, `UsdcPx`,
  `Ntli`, `UsdcNtli` or `Szi`.
* A map asks whether the format is readable: text may have any form, else
  it is a list of pairs. Lists are always read as lists.
* `TwapTrigger`, `TwapSchedule`, `TwapState`, `TwapTracker`, `WaitingTwap`,
  `LevelSummary`, `Level`, `Half`, `Slab`, `ValueState` and
  `MedianStreamTracker` have type parameters. Two readers of different field
  types share one `next_key`. One set is for `Spot`, the other for `Perp`.
* Fields have a short and a long name, such as `o` and `ownership`.
* Buffered contents are also read with the error type of serde_json.

How the match is constrained, beyond [the first packet](../RE-002-node115-elf-rmp-struct-readers/README.md):

* A function of a struct may also be accepted without a matched caller if a
  function of #115 calls it that states the name of this struct. This holds for
  75 of the 301 FDEs. Strings, switch tables and panic locations still agree.
* `Quantity`, `Map` and `List` fields in `message` state the #115 reader that
  they call. 11 of 13 have this one target. The other two are in structs with
  type parameters, where two instantiations are the same code.

Not matched: `any_inner` of `ActionDelayer`, `EthEventId`, `Half`,
`Hip3Schema`, `Level`, `MedianStreamTracker`, `RawMarginTable`,
`ReserveLegState`, `Slab`, `TwapSchedule`, `TwapState`, `TwapTracker`,
`TwapTrigger` and `WaitingTwap`. Their field names and order are matched, and
the field types are not settled.

Assumptions: the bodies of `Quantity`, `Map`, `List` and `Read` readers, and
the drop functions of their contents, are stand-ins. Element types only have
the size and drop form of the real ones. Names of type parameters are ours.

[Records](records.json) hold the models, matched FDEs and called addresses.
Offsets in [bodies.bin](bodies.bin) are cumulative body lengths. All addresses
are ELF VAs. No captured code was run. LSDAs are not compared. No gate change.

Test results: [Offline tests](offline.log) flip unmasked bytes, shift every
checked operand, and change each string, switch table, vtable and location of
own models of 400 bytes or more. Rust tests read maps and lists, both names of
a field, and missing, duplicate and wrong values.

Runtime logs: [Compilation and replay](offline.log), without the compiler
warnings of vendored crates, on Linux x86-64 with rustc 1.95.0, Python 3.12.3
and pyelftools 0.33. Only synthetic Rust tests ran. A third build from another
directory gave the same models.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-rmp-message-readers
for d in work/rmpm-{a,b}; do bash "$p/build.sh" "$d"; done
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/rmpm-test
python3 -B "$p/replay.py" work/rmpm-{a,b}
python3 -B -m unittest -v tests/test_elf_rmp_message_readers_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
