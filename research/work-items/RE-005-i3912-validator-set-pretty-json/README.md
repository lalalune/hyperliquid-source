# RE-005 #3912: the validator set in indented JSON

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what does 0x3676430 (695 bytes, a complete FDE) compile from?

Answer: the derived `Serialize` of a struct with the fields `profiles` and `epoch`, for
`&mut Serializer<&mut Vec<u8>, PrettyFormatter>`. All 619 bytes outside the relocation fields and the frame record are
equal. It has no exception table.

`epoch` has a type of its own. The target calls the entry writer of `profiles` (0x46525b0) but has the whole entry of
`epoch` inline: key writer 0x4713ba0, `": "`, number writer 0x43cdf40. With a plain `u64` the entry writer is shared and
stays a call (43 instructions differ). With a newtype whose writer is inlined early, the number is loaded too soon (33
differ). The match needs a derived newtype in another codegen unit than the struct writer, inlined at link time.

## Inferences and gaps

- The field names are strings of the target. The type names are ours, and so is the reading of `epoch` as a newtype: it
  follows from the inlining, not from a name in the target.
- `ValidatorProfile` is a stand-in. Its fields and text form do not reach the matched body and are not claimed. The entry
  writer of `profiles` has the size of the target here (1,182 bytes) but was not compared.
- `Signed`, `Voted`, `Round`, `Power` and `text` are build devices, found by search. They are not counted.

## Reproduce

```sh
P=research/work-items/RE-005-i3912-validator-set-pretty-json
bash $P/build.sh work/vs-a
bash $P/build.sh work/vs-b
python3 -B $P/replay.py work/vs-a work/vs-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_i3912_validator_set_pretty_json_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, four codegen units, overflow checks), pyelftools, GNU c++filt. All crates are vendored in
this repository. The controls in the test change every byte outside the fields, move each operand, and change the frame
record and both field names.
