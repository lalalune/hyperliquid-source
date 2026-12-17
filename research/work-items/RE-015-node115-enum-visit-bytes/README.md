# RE-015: four unit-enum visit_bytes readers in node 115 (relocation-qualified rebuild)

- Issue: 3909. Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: four complete .eh_frame FDEs. Static analysis only; the node was never executed.

| FDE | Size | Raw-equal | Relocation fields | Variants accepted | Component |
| --- | ---: | ---: | ---: | --- | --- |
| `0x22e1f90` | 316 | 295 | 6 | Spot, Mark, ExternalPerp | risk (`OracleKind`, l1/src/clearinghouse/oracle/oracle_kind.rs) |
| `0x22dc0f0` | 403 | 376 | 7 | Legacy, Eip2930, Eip1559, Eip4844, Eip7702 | evm |
| `0x22dc350` | 203 | 180 | 6 | Reth115 | evm |
| `0x22e0410` | 259 | 236 | 6 | Evm, Broadcaster | node-runtime |

Each is `__FieldVisitor::visit_bytes` of a derived Deserialize, instantiated for the rmp_serde error type. [harness/](harness/src/main.rs)
derives four enums with these variants and reads them with `rmp_serde::from_slice` (rustc 1.95.0, ThinLTO, serde 1.0.230,
rmp-serde 1.3.0). Every byte that differs lies inside a relocation field the linker emitted. No other FDE shares a masked body.

## Operands behind the mask

[verify.py](verify.py) resolves each masked operand on both sides ([records.json](records.json)). Equal in all four functions:
the variant name arrays (text and lengths), `String::from_utf8_lossy`, `Error::unknown_variant` and the
`_Unwind_Resume` import. The 7-entry jump table of `0x22dc0f0` is equal too.

**Not equal:** the two free calls in each function. They reach `_rjem_sdallocx` on both sides, but the node links another
jemalloc build, so that callee body differs. It is native-library code with its own registered window and is not credited here.

## Which build gives these sizes

Observation: the harness gives the node sizes when the enums are read only with `rmp_serde`. With the optional
`serde_json` feature, which also reads them from JSON, the same four functions become 337, 419, 200 and 266 B
([offline.log](offline.log)).

Inference: the node unit that holds these copies decodes the enums from MessagePack only. The compiler pass responsible was
not traced.

## Names, credit and limits

The variant names are observations from the node. The enum type names are not in these functions; they are working names taken from
the registered `visit_str` siblings (`0x22e20d0`, `0x22dc290`, `0x22dc420`, `0x22e0520`), which also give the component.
Each function is called by one or two registered rmp_serde `any_inner` copies. Four newly registered windows,
1,181 B in total. No acceptance gate changes.

## Replay

```sh
python3 research/work-items/RE-015-node115-enum-visit-bytes/verify.py --check   # no compiler needed
python3 research/work-items/RE-015-node115-enum-visit-bytes/verify.py --build   # cargo +1.95.0
python3 -m unittest tests.test_constants_enum_visit_bytes_115
```
