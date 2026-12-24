# RE-005 #3912: untagged indented JSON serializers of `ValidatorL1VoteAction`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what do 0x290fc40..0x2910dec (4,524 bytes) and 0x46cf1e0..0x46d0468 (4,744 bytes) compile from? Both are
complete FDEs. Their callers are writers of indented JSON (0x2539c50, 0x2614de0, 0x2837360; 0x4596460, 0x46335c0,
0x4729180).

Answer: the derived `Serialize` of `ValidatorL1VoteAction` for `&mut Serializer<&mut Vec<u8>, PrettyFormatter>`, in the
two crates that start at 0x2000000 and 0x3000000. All 4,132 and 4,336 bytes outside the relocation fields and both
frame records are equal. Neither has an exception table. The type is that of
`RE-005-node115-l1-vote-compact-json`, unchanged.

`replay.py` compares strings by content, the jump table entry by entry, panic locations by file, line and column, and
requires one address for each callee within a crate. `offline.log` is its output for two clean, equal builds. Of the 17
callee roles, 16 have a compiled size equal to that in the target.

## How the two copies differ

- 0x46cf1e0 has `serialize_entry::<str, Unvalidated<Token>>` inlined; 0x290fc40 calls it. One user of that function in the
  build for 0x46cf1e0 gives this.
- 0x46cf1e0 passes the number of fields to `serialize_tuple_variant` and `serialize_struct_variant`; 0x290fc40 does not.
  LLVM drops the argument when it has no effect in any caller. A caller with a variable number keeps it.

## Inferences and gaps

- The other users of the helpers in `src/main.rs`, and the functions `weigh`, are build devices. They give the helpers the
  callers and the codegen units their weight; the choice was found by search, not read from the target. They are not
  counted.
- An earlier build had equal bytes but LLVM had merged `serialize_field::<User>` with the equal
  `serialize_field::<Address>`. The target has both (0x4734000, 0x4733010), and `replay.py` rejects the merged build.
- `serialize_entry::<str, Unvalidated<Token>>` has 251 bytes here and 258 in the target (0x258e550). Callee bodies are not
  credited by this packet.
- The tagged indented copy 0x46d1dd0 (5,480 bytes) is not matched here.

## Reproduce

```sh
P=research/work-items/RE-005-node115-l1-vote-pretty-json
bash $P/build.sh work/pj-a
bash $P/build.sh work/pj-b
python3 -B $P/replay.py work/pj-a work/pj-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_l1_vote_pretty_json_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, four codegen units, overflow checks), pyelftools, GNU c++filt. All crates are vendored in
this repository. The controls in the test change every byte outside the fields, move each operand, change the
frame records, and exchange the two copies.
