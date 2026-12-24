# RE-005 #3912: the order grouping in indented JSON

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what does 0x4220c60 (1,174 bytes, a complete FDE) compile from?

Answer: the `Serialize` of an enum with the unit variants `na`, `normalTpsl` and `positionTpsl` and the newtype variant
`p` (a `u32`), for `&mut Serializer<&mut Vec<u8>, PrettyFormatter>`. All 1,074 bytes outside the relocation fields and the
frame record are equal. It has no exception table.

The enum is written through a converted copy, here `#[serde(into = "Wire")]`. For `p` the target first builds the whole
value on its stack (the tag 3 at `rsp+8`, the number at `rsp+0xc`) and then passes the number by address to the writer
0x4221260. `RE-005-i3912-tagged-arm-grouping` rebuilds the value by hand in the MessagePack writer of the same enum.

## Inferences and gaps

- The variant names are strings of the target. The type names are ours. A hand-written `Serialize` that copies the value
  could give the same code, so `into` is a reading, not a fact.
- What `p` means is unknown. `Fee` is only a name.
- The match depends on the rest of the program: three codegen units, the tagged action enum and the other users of the
  shared writers in `src/main.rs`, `src/set.rs` and `src/vote.rs`. They are build devices, found by search, and are not
  counted. A smaller program gave another inlining of the helpers.
- 0x4221260 has the size of the target here (427 bytes) but was not compared.

## Reproduce

```sh
P=research/work-items/RE-005-i3912-grouping-pretty-json
bash $P/build.sh work/gr-a
bash $P/build.sh work/gr-b
python3 -B $P/replay.py work/gr-a work/gr-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_i3912_grouping_pretty_json_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, three codegen units, overflow checks), pyelftools, GNU c++filt. All crates are vendored in
this repository. The controls in the test change every byte outside the fields, move each operand, and change the frame
record and each variant name.
