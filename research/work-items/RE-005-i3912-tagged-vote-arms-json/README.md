# RE-005 #3912: three `VoteGlobalAction` variants in tagged, indented JSON

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what do 0x4726ea0 (1,040 bytes), 0x472b180 (862) and 0x472d5c0 (1,005) compile from? Each is a complete FDE and
is reached once, by a tail jump of the dispatcher 0x46bd4e0 (`RE-005-i3912-vote-global-pretty-dispatch`). The other
variant writers of this dispatcher were matched before.

Answer: `TaggedSerializer::serialize_newtype_variant` for `&mut Serializer<&mut Vec<u8>, PrettyFormatter>` with the
payloads of the variants `jj`, `l` and `a`. All 2,635 bytes outside the relocation fields and the three frame records are
equal. None has an exception table.

| FDE | Variant | Payload |
| --- | --- | --- |
| 0x4726ea0 | `jj` | read as four bytes, written as `u8` |
| 0x472b180 | `l` | `BTreeSet<u32>` |
| 0x472d5c0 | `a` | `String` |

## Why the shared crate did not give them

`node115-alt-trading-action-serialize` has the same variants. Two things differ here.

- The payload types are in another codegen unit than the dispatcher. The target clears `eax` at the end of the three
  functions although none of them can fail. LLVM drops that when it sees early that the result is constant, which it does
  when the payload serializer is in the same unit. In separate units it learns this too late.
- `jj` is loaded as a dword (`mov eax, [rbx+8]` at 0x46bdeea) and only its low byte is written. The crate has `u8`.

## Inferences and gaps

- The names `Heading`, `Assets` and `Wide` are ours. What `jj` counts, and why it is wider than what is written, is unknown.
- The other roots in `src/main.rs` and the functions `weigh` are build devices, found by search. The match needs the
  MessagePack roots, the writer to a file, and a second user of the set writer. They are not counted.
- The set writer has 1,307 bytes here and 1,378 in the target (0x45f8db0). It is matched in `RE-005-i3912-asset-sequence`
  and not credited here.

## Reproduce

```sh
P=research/work-items/RE-005-i3912-tagged-vote-arms-json
bash $P/build.sh work/tv-a
bash $P/build.sh work/tv-b
python3 -B $P/replay.py work/tv-a work/tv-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_i3912_tagged_vote_arms_json_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, three codegen units, overflow checks), pyelftools, GNU c++filt. All crates are vendored in
this repository. The controls in the test change every byte outside the fields, move each operand, change the frame
records, a variant name, and exchange two variants.
