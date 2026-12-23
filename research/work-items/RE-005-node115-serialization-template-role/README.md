# RE-005 #3907 · MessagePack reader of UnvalidatedTemplateRole

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

Question: the harness of RE-004-node115-fee-state-visitors gives this reader the right length and the same instructions, but
a stack frame of 0x158 bytes instead of 0x178. Which definition explains the missing 0x20 bytes?

## Observations

3 complete functions, 16,482 bytes, 15,639 raw-equal, from 1 compiled bodies. All bytes outside the recorded relocated
fields are equal: 0x1b02490, 0x30a6510 and 0x4a6a150, 5,494 bytes each, `rmp_serde` `any_inner` with the variant
visitor of the enum. The error texts behind the functions name `struct variant UnvalidatedTemplateRole::StandaloneOutcome` and
`::QuestionOutcome`, and the field is `parent`.

* `parent` is an unvalidated template identifier: a one-field wrapper around the string newtype `TemplateId`, like the
  other user-supplied values of these requests. `template-id.patch` makes that change, also for the `id` of the
  template records. The wrapper adds one 0x20-byte result slot that is never read, and nothing else.
* Fifteen spellings of the two payload types were compiled in one build. With `TemplateId` directly, a wrapped string inside it,
  or a hand-written conversion of the string the frame stays 0x158. A transparent, `from` or hand-written wrapper around it gives
  0x168. Only the derived newtype wrapper gives 0x178. Wrapping the side names does not change the frame.

## Checks

`census.py` uses the selection and the controls of RE-005-node115-serialization-unit-partitions. `--verify` repeats the byte
and operand comparison from the saved body and rejects extents one byte short or long, a start one byte later, and one
flipped byte at the start, middle and end of the unmasked bytes.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools 0.33, binutils, patch. Static only; no captured or compiled program
is run. The build takes about 2 minutes.

```sh
p=research/work-items/RE-005-node115-serialization-template-role
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/tunits
python3 -B $p/census.py --verify work/tunits | cmp - $p/offline.log
python3 tools/run_tests.py --only tests/test_serialization_template_role_115.py
```

## Limits

* The three copies are equal outside relocated fields; `census.json` keeps every operand's destination in `edges`. Which
  request reaches which copy is not established.
* That the wrapper of `parent` is the same type as the other unvalidated wrappers is an inference from the name of the enum.
  A wrapper with another serde name would give the same bytes. No gate changes.
