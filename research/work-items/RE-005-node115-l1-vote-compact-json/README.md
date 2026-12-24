# RE-005 #3912: untagged compact JSON serializer of `ValidatorL1VoteAction`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what does 0x290e590..0x290f3c2 (3,634 bytes, complete FDE) compile from? Its only direct caller is
0x26296d0, a `Serializer::serialize_newtype_variant` for compact JSON.

Answer: the derived `Serialize` of `ValidatorL1VoteAction` for `&mut serde_json::Serializer<&mut Vec<u8>>`.
All 3,314 bytes outside the relocation fields and the frame record are equal. It has no exception table.

The variants `D Q C P G O E` and their payloads are those established for the tagged copies in
`RE-005-node115-vote-msgpack-serializers`, whose `actions` crate this build uses. `replay.py` compares strings by
content, the jump table entry by entry, panic locations by file, line and column, and requires one address for
each callee. The 9 callees and their sizes are in `offline.log`; 7 of 9 have the size of the target.

## Inferences and gaps

- `src/vote.rs` repeats the enum so that it is in a module of its own; `P` holds a text type from another module.
  The three string payloads `D`, `P`, `G` have equal code after inlining. The target keeps them as three arms, which
  the compiler merges into fewer unless the text types are in different codegen units. That they are three
  distinct types is therefore supported; their names are ours.
- The functions `weigh` in `src/main.rs` are unreferenced filler that sets the weight of codegen units. Their number
  (4, 2, 1, 1) was found by search over partitions printed by `-Zprint-mono-items`, not read from the target. The
  partition that matches has the vote, `serde_json::ser` with the vote payloads, and `alloc::raw_vec` in three
  different units. The filler is not counted.
- `Hashes` gives `impl_serde::serialize::serialize_raw` a second user. The target has 27 callers of it (0x26310e0).
- `serialize_entry::<str, Unvalidated<Token>>` has 387 bytes here and 492 in the target (0x25a0120): the
  integer writer is a separate function here and partly inlined there. `do_reserve_and_handle` differs too.
  Callee bodies are not credited by this packet.

## Reproduce

```sh
P=research/work-items/RE-005-node115-l1-vote-compact-json
bash $P/build.sh work/cj-a
bash $P/build.sh work/cj-b
python3 -B $P/replay.py work/cj-a work/cj-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_l1_vote_compact_json_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, four codegen units, overflow checks), pyelftools, GNU c++filt. All crates are vendored in
this repository. The controls in the test change every byte outside the fields, move each operand, and change the
frame record.
