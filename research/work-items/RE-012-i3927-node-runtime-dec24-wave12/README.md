# RE-012 #3927, dec24 wave 12: drop code of a nested enum and an axum route constructor (2 FDEs, 935 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address. Both
  unwind records are equal. Both jump tables of the drop code branch to the same offsets, case by case.

| Key | #115 start | Bytes | Attribution | Compiled function |
| --- | --- | ---: | --- | --- |
| `drop` | `0x2308ae0` | 603 | node-runtime, `rust-core` | `drop_in_place` of an enum that holds another enum |
| `route` | `0x2cf9e80` | 332 | node-runtime, `vendored-crates` | `MethodRouter` with one boxed handler |

## Observed: the dropped enum

- The outer tag shares the first word with a vector capacity. That variant (case 3) holds a vector of 20-byte rows
  without drop code, then the inner enum at +0x18.
- Case 4 holds a small-or-large map at +0x08 with 32-byte ring rows. Case 5 holds a vector of 72-byte rows that start
  with a string. Cases 0, 1, 2 and 6 free nothing. Any later case frees one string at +0x08.
- The inner tag shares the first word with a string capacity (case 21, four strings). Cases 0 to 7 and 12 to 14 free
  nothing. The other cases free one or two strings; case 10 also frees a vector of 32-byte rows with a string.
- In inner case 15 the two strings start 16 bytes into the payload. rustc puts the field with the most spare values
  first, so a 16-byte field with more spare values than a string precedes them. `Option<u64>` fits.

## Observed: the route

- The router has eight empty endpoints, a default fallback with a zero-sized service and an empty allow header. Eight
  endpoints is the layout of axum 0.6; axum 0.8 has nine. This corrects the reading of this function in
  `RE-002-i3929-p01-axum-into-route`, which counted the fallback's tag as a ninth endpoint. That packet's own window is
  not affected by the byte comparison here.
- The handler takes 40 bytes: one word and a 32-byte value. It is boxed together with a function pointer.

## Inferred, not established

- All type, variant and method names are ours. Variants that free nothing are modelled with a `u64`; their fields are
  unknown. How many variants follow the last table case is unknown; the model has one for each enum.
- The model of the router is written after the public shape of axum 0.6 and is not the crate. The function pointer is
  declared before the handler, because that order is seen in #115. Which HTTP method is registered is not visible: the
  callee `0x2d4adf0` receives no filter argument.
- `route` is tagged as vendored code because its body is inlined axum. That the captures belong to node code is likely
  from its callers (`0x2aeaef0`, `0x2cb6500`) but gives no first-party credit here.
- Eight codegen units are a build condition, not a finding about the original build.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one within a
window, the jump tables, and the address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline
builds, each with an empty `CARGO_HOME`, and requires the committed bodies. The unwind verdicts are in
[offline.log](offline.log). `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions per window. The unit test also rejects a changed jump table.

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave12/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave12_115
