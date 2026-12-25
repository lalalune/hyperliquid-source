# RE-005 #3912 · Buffered Vec<SetGlobalOracleKindMap> readers 0x2682720 and 0x2685030

- Component: action-wire (serde generic over a type of the `Action` model, so the windows carry `dependency: vendored-crates`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

The 5-unit build of [RE-010-alt-action-deserializers](../RE-010-alt-action-deserializers/) gives both `VecVisitor::visit_seq`
functions the target length, but they differ in one call. What makes #115 call the vector growth through the GOT?

## Result

The growth function comes from a crate below the one that reads. `RawVec::grow_one` is `#[inline(never)]`, and rustc reuses such a
generic from an upstream crate when that crate has already instantiated it for the same element. The call then goes through the
GOT. `build.sh` adds one function to the model crate that pushes a `SetGlobalOracleKindMap` onto a vector. Nothing else changes,
and both readers match:

| Reader | Extent | Error type | Raw | Outside relocations |
|---|---|---|---|---|
| `visit_seq` | 0x2682720..0x2682a6f (847) | rmp_serde | 780 | 775 of 775 |
| `visit_seq` | 0x2685030..0x268535c (812) | serde_json | 744 | 740 of 740 |

CIE, CFI program and LSDA agree for both. The bodies are compiler output, with no byte rewritten or filled in.

## Observations

- 0x2682720 is called once, at 0x1fed744, and 0x2685030 once, at 0x1fe94ef. Both callers are registered
  `ContentDeserializer::deserialize_seq` instances. FDE and LSDA addresses are in `offline.log`.
- Both pass the 22-byte name `SetGlobalOracleKindMap` (0x5f178d) to a newtype reader (0x21264e0 and 0x2125e30).
- The GOT slot 0x64e6158 holds 0x43bc3d0, a registered `grow_one` for elements of 48 bytes. That is the size of two optional strings.
- The panic location of both agrees in file, line and column.
- 8 of 9 helpers agree outside their fields in the same build. `grow_one` itself does not: 38 bytes here, because this build
  keeps another split of it, against 100. Its own window comes from another packet. No credit is taken for helpers.

## Inference and unknowns

- In #115 a crate below the Action readers grows a vector of these rows (or of rows that rustc treats as the same type). Which code
  does that is unknown. `push_prices` is a build device, not a claim about the node.
- Any other reader that calls a `grow_one` through the GOT needs the same condition for its own element type.

## Controls

`check.py` changes each byte (outside the fields it must fail, inside it must not), drops a field, and shifts and extends the
extents. `control.log` is the same build without `push_prices`: equal lengths, different bodies.

## Reproduce

Python 3.12, pyelftools, rustc and cargo 1.95.0, from the repository root.

```sh
p=research/work-items/RE-005-i3912-oracle-kind-rows
bash "$p/build.sh" work/oka work/deps79; bash "$p/build.sh" work/okb work/deps79
bash "$p/build.sh" work/okp work/deps79 plain
python3 -B "$p/check.py" --build work/oka work/okb | diff "$p/offline.log" -
python3 -B "$p/check.py" --control work/okp | diff "$p/control.log" -
python3 tools/run_tests.py --only tests/test_action_wire_oracle_kind_rows_115.py
```
