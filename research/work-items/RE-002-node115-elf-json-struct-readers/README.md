# RE-002 #3929 · Rebuild 178 derived JSON struct readers

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR-04. The unmatched serde_json code of #115 contains 572 functions
(2.59 MB) that read one struct each. Can they be rebuilt from plain
`#[derive(Deserialize)]` structs, and which field names, order, aliases and
defaults does that require?

## Evidence

Change types: non-ui

Proof of change: The structs for [the first and third](src/first.rs) and
[the second](src/second.rs) reader crate are independent Rust on the vendored
serde 1.0.229 and serde_json 1.0.154. [Replay](replay.py) matches 178 complete
FDEs, 433,442 bytes, of which 391,264 are equal before placement. All 389,630
bytes outside relocation fields agree.

| Area of .text | Structs | Bytes | Enum variants | Bytes |
| --- | ---: | ---: | ---: | ---: |
| First, 0x1dxxxxx to 0x1fxxxxx | 74 | 179,506 | 20 | 49,703 |
| Second, 0x3fxxxxx to 0x41xxxxx | 62 | 149,239 | 18 | 46,301 |
| Third, 0x52xxxxx | 4 | 8,693 | 0 | 0 |

Each function is `Deserializer::deserialize_struct` for the derived visitor. It
reads the struct from an object or a list. What the code fixes:

* Names and aliases: keys are compared as constants inside the function. For
  instance `StakeDiscount.boms` may also be `boms_staked` or
  `bps_of_max_supply_staked`.
* Declaration order: required fields are checked for `missing field` in that
  order. It is also the order of the list form.
* Defaults: a field without that check has `#[serde(default)]` or is an Option.
* Types: integers, floats, strings, 20-byte and 32-byte hashes, times and
  durations follow the target. A duration is a finite number that is not
  negative, or else `invalid Duration`.

How the match is constrained:

* The module name states the address of each struct, and it must match there.
  Enum variants have to match at exactly one place.
* The visitor must write the struct name that the source uses. That text is
  read through the matched naming function of the target.
* Strings, switch tables, vtables and all 923 panic locations are compared.
  The locations in de.rs have equal lines. Those in read.rs are 597 here and
  570 in #115, the known [difference of release](../RE-002-node115-deps-wave-json-version/README.md).
* 355 of 360 called functions have one target per area. The other five names
  are shared on purpose, by stand-ins or by the variants of one enum.

Assumptions: fields typed `Read<T, READER>` are stand-ins. `READER` is the #115
address of the function that reads the field, and `T` only has the size, niche
and drop glue that the code shows. The real types of these fields stay open.
Variants named `V` with a number are fillers with an invented content. Only the
number of variants and the index of the named ones come from #115.
Fields of equal type that are both optional could be declared in another order.

Crate layout that the code requires: 16 codegen units. In the second crate the
`io::Error` drop takes the error by value, which needs a second user of it in
the codegen unit of `Deserializer`, hence two builds.

[Records](records.json) hold the models, matched FDEs and called addresses.
Offsets in [bodies.bin](bodies.bin) are cumulative body lengths. All addresses
are ELF VAs. No captured code was run. LSDAs are not compared.

Open: 394 of the 572 readers. Their structs are not given here, because the
field types tried so far do not give the same code. No gate change.

Test results: [Offline tests](offline.log) flip unmasked bytes of every
function, shift every checked operand, and change each string, switch table,
vtable and location. Rust tests read objects and lists, aliases,
defaults, and missing, duplicate and wrong values.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-json-struct-readers
for d in work/structs-{a,b}; do bash "$p/build.sh" "$d"; done
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/structs-test
python3 -B "$p/replay.py" work/structs-{a,b}
python3 -B -m unittest -v tests/test_elf_json_struct_readers_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
