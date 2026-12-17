# RE-010 #3924: wrappers that build a checked request

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Nine complete FDEs, 4,317 bytes, all first-party.

| Wrapper | Direct router | Timed router | Recording router | Bytes each |
|---|---|---|---|---|
| number_request | 0x2c33690 | 0x55772d0 | 0x55770e0 | 491 |
| text_request | 0x246ce50 | 0x59da7b0 | 0x59da5e0 | 459 |
| name_request | 0x2c74a70 | 0x560a360 | 0x560a170 | 489 |

## What the code shows

- number_request refuses an index at or above the count at state+0xb8 (error 0xfa), an amount of
  `u64::MAX / 20` or more (0x154), and either optional position when it is outside the table at
  state+0x7c0 (0x156). It then calls the shared submit function with no extra number.
- text_request passes six strings of the request to a parser. On success it calls the same submit
  function with the number at request+0xb0.
- name_request refuses the same index range, a name above 100 bytes (0x158), and a name that the
  function at 0x3c4a730 refuses. A missing name is allowed.
- Both checks return the built value in a `Result`. The value overlaps the error, which is why
  number_request stores the 16-bit error code as a 64-bit word.
- Error 0x158 is modelled without a payload. The word beside it is the text that the length check
  hands back. `RE-010-node115-class-gated-wrappers` models that word as a payload; that packet has
  not been rebuilt with this model, so which one is right there is open.
- The 184-byte submit argument has the layout already recorded in
  `RE-007-node115-dex-registry-register-generic`. Its field order sets the copy order here too.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 4,317 bytes equal the node.
- Operands: 24. Direct callees must be FDE starts, and GOT slots are checked by content.
- CIE and CFI equal the node. None of these FDEs has an exception table.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.

## Assumptions

- Names are chosen here. They are not symbols from the node.
- The value passed to the parser is modelled as an empty `Option<u64>`. A plain zero `u64` gives
  the same bytes.
- Only number_request reads a field that moves in the recording layout. The other two wrappers have
  the same code in every copy and differ only in their callees.
- The error's owning variants are stand-ins that keep its drop function (0x44e0810) out of line.
- Callee bodies are stand-ins or undefined symbols that keep the call boundary.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies. Each router copy is built
with its own `--cfg` (`direct`, `timed` or `recording`).

```sh
p=research/work-items/RE-010-node115-request-builders
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_request_builders_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
