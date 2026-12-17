# RE-002 #3929 · Rebuild MessagePack readers of derived structs

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR-04. About 16 MB of unmatched #115 code handles rmp_serde values. Are the
structs known from [their JSON readers](../RE-002-node115-elf-json-struct-readers/)
also read from MessagePack, and does the same source give that code?

## Evidence

Change types: non-ui

Proof of change: [The structs](types/src/list.rs) are independent Rust on the
vendored serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14 and chrono 0.4.38.
[Replay](replay.py) matches 1,761 complete FDEs, 910,761 bytes, of which
841,322 are equal before placement. All 837,549 bytes outside relocation
fields agree. 243 of these FDEs, 622,543 bytes, had no match before.

| Function | Matched | Bytes | Not matched before | Bytes |
| --- | ---: | ---: | ---: | ---: |
| `any_inner` for a struct | 77 | 458,693 | 65 | 387,836 |
| `any_inner` for an enum variant | 21 | 116,550 | 21 | 116,550 |
| Readers from buffered contents | 27 | 72,183 | 27 | 72,183 |
| `visit_seq` for a struct given as bytes | 99 | 40,455 | 80 | 32,786 |
| Field names given as bytes | 130 | 25,088 | 24 | 9,241 |
| Other visitor methods, `any_num`, drops | 1,407 | 197,792 | 26 | 3,947 |

Another 299 FDEs of std, chrono and serde that these call match as well and
are kept as support. Most structs have three readers, one in each of three
parts of .text that hold a copy of rmp_serde.

How the match is constrained:

* A struct reader has to name its struct. The text is `struct UserAndUsd with
  2 elements` in the reader, or, if every field has a default, `struct
  ReferralState` in the formatter that the reader reaches through its visitor.
  Bodies that agree but name another struct are rejected.
* Every other function must be called by a matched one, in the same role.
  No struct has two `any_inner` in one part of .text.
* Strings, 263 switch tables, vtables and all 413 panic locations are compared.
  File, line and column agree with the vendored releases.
* The formatter that writes `field identifier` has one name here for all structs.
  The compiler merges its copies, and the name left depends on the checkout path.
* 1,688 of 1,811 called functions have one target per part. The others are
  equal roles of different types, such as the variants of one enum.

What the code shows beyond the JSON readers:

* Times have two forms. Some fields hold a newtype `Time` of chrono's
  `NaiveDateTime`, others a newtype `Time` of that newtype.
* A list that is too long gives `array had incorrect length`. A struct may
  also be given as bytes, which are then read as a list of numbers.

Crate layout that the code requires: the types are used in
[a crate below the program](types/src/lib.rs), since `any_num` is called
through the GOT. [A second user](src/renamed.rs) of the newtype readers keeps
the name as an argument.

Assumptions: fields typed `Read` and variants named `V` with a number are
stand-ins, as in the JSON packet. Modules state the address of the JSON
reader. The names `NestedTime` and `Renamed` are ours.

[Records](records.json) hold the models, matched FDEs and called addresses.
Offsets in [bodies.bin](bodies.bin) are cumulative body lengths. All addresses
are ELF VAs. No captured code was run. LSDAs are not compared. No gate change.

Test results: [Offline tests](offline.log) flip unmasked bytes of every own
model, shift every checked operand, and change each string, switch table,
vtable and location. Rust tests read maps and lists, defaults, both forms of
time, and missing, duplicate and wrong values.

Runtime logs: [Compilation and replay](offline.log), without the compiler warnings
of vendored crates, on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-rmp-struct-readers
for d in work/rmp-{a,b}; do bash "$p/build.sh" "$d"; done
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/rmp-test
python3 -B "$p/replay.py" work/rmp-{a,b}
python3 -B -m unittest -v tests/test_elf_rmp_struct_readers_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
