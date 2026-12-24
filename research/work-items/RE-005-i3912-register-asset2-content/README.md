# RE-005 #3912: `RegisterAssetRequest2` written into buffered fields

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what does 0x46afc60..0x46b0339 (1,753 bytes, complete FDE) compile from? The earlier rebuild in
`RE-004-i3908-p02v-assets-near-miss-extents` had 1,751 bytes and was registered as an extent mismatch.

Answer: the derived `Serialize` of `RegisterAssetRequest2` for serde's `ContentSerializer` with the error of
`rmp_serde::encode`. All 1,569 bytes outside the relocation fields, the exception table and the frame record are equal.
`replay.py` compares strings and tables by content and requires one address for each callee. `offline.log` is its output
for two clean, equal builds. This replaces the extent mismatch.

## What the earlier rebuild had wrong

- `MarginMode` was declared as `StrictIsolated`, `NoCross`, `Normal`. The tables of the target (pointers 0x6494428, lengths
  0x7de710) give `normal`, `noCross`, `strictIsolated` for 0, 1, 2. The order has no effect on the instructions, so only the
  comparison of the tables shows it.
- Its binary crate had one codegen unit. The target has two copies of `drop_in_place::<Content>`: the loops that drop the
  fields call 0x3d90d10 and the landing pads call 0x46ecd10. This needs the request and serde's writers in one unit and
  other users of `Content` in another.
- `MarginMode` is in a module, and unit, of its own. The target loads the names through a table of pointers, not of
  offsets, as after inlining at link time.
- `RawVec::<(&str, Content)>::grow_one` (0x43bc0c0) is called through the GOT. rustc shares functions that are never
  inlined with later crates, so an earlier crate has it. `earlier/` stands for that crate.
- `RegisterAssetRequest`, the other user of the field `marginTableId`, is in the module of the request. Then all callers of
  0x45a8050 are in its unit, and LLVM removes the key and passes the number by value.

## Inferences and gaps

- The functions `weigh` in `src/main.rs` are unreferenced filler that gives the modules the weight for this partition. They
  were chosen from how rustc merges units, not read from the target, and are not counted. Neither is `earlier/`: its
  types are ours, and only the function above is known of that crate.
- `serialize_field::<Unvalidated<MarginTableId>>` has 403 bytes here and 536 in the target (0x45a8050), and `grow_one` 88
  and 100. Callee bodies are not credited by this packet.
- `Unvalidated`, `UnvalidatedString` and the field names are strings of #115. The names of the modules are ours.

## Reproduce

```sh
P=research/work-items/RE-005-i3912-register-asset2-content
bash $P/build.sh work/ra-a
bash $P/build.sh work/ra-b
python3 -B $P/replay.py work/ra-a work/ra-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_i3912_register_asset2_content_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, three codegen units, overflow checks), pyelftools, GNU c++filt. All crates are vendored in
this repository. The controls in the test change every byte outside the fields, move each operand, change the
exception table and the frame record, reverse the table of `MarginMode` and exchange the copies of `drop_in_place`.
