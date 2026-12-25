# RE-005 #3912 · Buffered SetGlobalAction reader 0x3a651e0

- Component: action-wire (the generic body is serde code, so the window carries `dependency: vendored-crates`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

[RE-008-i3912-oid-global-set-readers](../RE-008-i3912-oid-global-set-readers/) matched the MessagePack-error readers of `SetGlobalAction`
and left the JSON-error reader 0x3a651e0..0x3a66b53 (6515 bytes) open at 6958 or 7020 built bytes. What is still wrong in the model?

## Result

The type of the first field. `pxs` is a named newtype around the collection (`UnvalidatedVec<_>`), as `external_perp_pxs` already was
(`UnvalidatedMap`). With that change, 16 codegen units and LLVM's default import limit the reader has the target length. All 6087 bytes
outside 107 four-byte relocation fields agree (6133 of 6515 raw), and CIE, CFI program and LSDA agree. Nothing is rewritten or filled in.

`control.log` is the same build with the RE-008 model alone: 6958 bytes.

## Observations

- `ContentDeserializer::deserialize_struct` with the expectation `struct SetGlobalAction with 4 elements`, json error methods.
  FDE 0x123334c, LSDA 0x2e5830. Direct calls at 0x36b9b59 in 0x36b8c90 and 0x36c0aa9 in 0x36bf4f0, both registered Action readers.
- `pxs` is read by 0x3aa3ff0, a `deserialize_newtype_struct` that takes off two more newtype layers before `deserialize_seq`.
- A sequence with one element is accepted: only element 0 has an `invalid_length` path of its own, and only `pxs` has a missing-field path. So the
  other three fields have a default. The default of `external_perp_pxs` is the empty ring form of the map (0x3a65a03).
- The two optional prices are read by 0x3989910, which calls the string reader 0x3a9c8b0 for a newtype of a newtype of `String`. So they are
  `Option<UnvalidatedString>` here and not `Option<DecimalString>`; the parent body is the same for both.
- 25 of 27 helpers agree outside their fields in the same build. 0x3aa3460 (map reader, 396 against 326) and 0x3b62a40 (`SetGlobalAction`
  drop glue, 374 against 399) do not; both are registered from other builds. No credit is taken for helpers.

## Inference and unknowns

- The wrapper names are taken from the model. What is checked after decoding is not visible here.
- The MessagePack readers do not depend on the change: 0x3a30950 still matches in this build.
- Scratch builds of the same source at 5 and 8 units give 6409 bytes for the JSON reader, all equal to 0x2095900 outside the
  fields. That function belongs to another task and is not claimed here.

## Controls

`check.py` changes each byte (outside the fields it must fail, inside it must not), drops a field, and shifts and extends the
extent. `control.log` is the build without this packet's change.

## Reproduce

Python 3.12, pyelftools, rustc and cargo 1.95.0, from the repository root. `work/deps79` is the locked dependency build that
`../RE-005-i3912-buffered-dex-vote-match/build.sh` makes when it is absent.

```sh
p=research/work-items/RE-005-i3912-buffered-set-global
bash "$p/build.sh" work/sga work/deps79; bash "$p/build.sh" work/sgb work/deps79
bash "$p/build.sh" work/sgp work/deps79 plain
python3 -B "$p/check.py" --build work/sga work/sgb | diff "$p/offline.log" -
python3 -B "$p/check.py" --control work/sgp | diff "$p/control.log" -
python3 tools/run_tests.py --only tests/test_action_wire_buffered_structs_115.py
```
