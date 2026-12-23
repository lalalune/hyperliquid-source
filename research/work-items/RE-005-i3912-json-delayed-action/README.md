# RE-005 #3912 · JSON DelayedAction reader 0x3fd7b40

- Component: action-wire (the generic body is serde_json code, so the window carries `dependency: vendored-crates`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

[RE-001-delayed-json-38aeb70](../RE-001-delayed-json-38aeb70/) matched the sequence visitor that calls 0x3fd7b40..0x3fd9318 (6104 bytes)
and left the row reader open. Does the six-field model of the row, with the Action decoders of this repository, give its body?

## Result

Yes. `driver.rs` with four codegen units gives the target length, and all 5536 bytes outside 142 four-byte relocation fields agree (5567
of 6104 raw). CIE, CFI program and LSDA agree. Nothing is rewritten or filled in.

## Observations

- `Deserializer::deserialize_struct` over a text input with the expectation `struct DelayedAction with 6 elements`. FDE 0x1285378,
  LSDA 0x31d7d0. One direct call, at 0x38aec31 in the matched visitor 0x38aeb70.
- Fields in order: `user` (20-byte hex), `action` (the registered Action reader 0x36bf4f0), `id` (the registered
  `DelayedActionId` reader 0x40f6cb0), `is_frontend` (bool), `expires_after` (option, absent key accepted), `broadcaster` (0x3c13190).
  The other five have a missing-field path. Unknown keys are skipped.
- The value has 328 bytes: `expires_after` at 0, `action` at 16, `id` at 256, `user` at 272, `is_frontend` at 292, `broadcaster` at 293.
- Six panic locations agree on crate, file, line and column with serde_json 1.0.152 (`read.rs` 570). With 1.0.154 the same body matches but
  `read.rs` is at 597.
- 20 of 26 helpers agree outside their fields in the same build. `offline.log` lists the other six with both sizes. The Action reader is
  registered from [another build](../RE-005-i3912-json-action-readers/). No credit is taken for helpers.

## What decided the match

Only the error cleanup after `end_map` and `end_seq` differed at first. #115 takes the serde_json error apart in place and calls only the
`io::Error` drop glue 0x3f38b20. Our build called the drop glue of the whole error code. Two extra users of the `io::Error` drop glue
in the codegen unit of the Action code give the #115 form. In the unit of `DelayedAction` they do not (`control.log`: 6060
bytes). This is a build device for the partition, not a claim about the node's source.

## Unknowns

- Names of the wrappers around the height and the broadcaster payloads come from earlier models. `broadcaster` (built 931 against 910 bytes) uses
  the repository's hex type for the 32-byte hash, while #115 reads it with alloy's `FixedBytes<32>` (0x3d411c0).
- The unit of `expires_after` is not visible here.
- A second JSON copy, 0x1f5ab90 (6064 bytes), belongs to another task. In scratch builds the same driver with 10 or 12 units, with `own_unit`
  and serde_json 1.0.154, agrees with it outside the fields. It is not claimed here.

## Controls

`check.py` changes each byte (outside the fields it must fail, inside it must not), drops a field, and shifts and extends the
extent. `control.log` is the build with the extra users in the other unit.

## Reproduce

Python 3.12, pyelftools, rustc and cargo 1.95.0, from the repository root:

```sh
p=research/work-items/RE-005-i3912-json-delayed-action
bash "$p/build.sh" work/ja work/deps52; bash "$p/build.sh" work/jb work/deps52
bash "$p/build.sh" work/jc work/deps52 --cfg own_unit
python3 -B "$p/check.py" --build work/ja work/jb | diff "$p/offline.log" -
python3 -B "$p/check.py" --control work/jc | diff "$p/control.log" -
python3 tools/run_tests.py --only tests/test_action_wire_buffered_structs_115.py
```
