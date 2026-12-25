# RE-006 #3911 · The build mode text and its 28 transport readers in one program

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux.
- Claim: 30 operands of 28 matched functions name a static that, compiled in the same program, equals 0x64f01c0 of #115 with its initializer
  0x1568de0. No registry entry and no gate changes here.

## Question

The [identity closure](../RE-012-i3911-transport-identity-closure/README.md) leaves 44 operands open, because the harness of the transport function has another
function behind the static. 30 of them name the cell 0x64f01c0. Its initializer is matched, but
[in a program of its own](../RE-006-node115-transport-4of4-dec24-build-mode-initializer/README.md). Do the reader and the real initializer also match together?

## Result

**Yes, for all 28 functions and 30 operands** ([records.json](records.json)).

| Program | Functions |
| --- | --- |
| `shared-encode` | 0x2700cc0, 0x2701050, 0x27013e0, 0x2701770, 0x5860f30, 0x58610b0, 0x5861230, 0x58613b0, 0x5861530, 0x58616b0, 0x5861830, 0x58619b0, 0x5861b30, 0x5861cb0 |
| `timed-decode` | 0x58606f0, 0x5860830, 0x5860970, 0x5860a90, 0x5860bb0, 0x5860cd0, 0x5860e10 |
| `abci-decode`, `consensus-decode`, `evm-decode` | 0x26fe940, 0x27005e0, 0x26ff830 |
| `limited-decode`, `greeting-decode` | 0x26ff210, 0x2700010 |
| `tracker` | 0x477dea0 (three operands) |
| `rate-reload` | 0x57d32a0 |

All 20,166 bytes of the functions equal #115 outside relocation fields. All nine programs compile the same cell: the state word 3 and the 2,364 bytes
of the initializer, equal outside its 54 fields. Those fields are the subject of the initializer's packet.

## Method

The harnesses are those of earlier packets; `PROGRAMS` in [verify.py](verify.py) names each. They build in a scratch copy of the checkout with one change:
`node115_base::build_mode::cached_arguments` comes from the crate of the initializer's packet, which keeps its five codegen units. The readers keep
their source and their code.

- `timed-decode` and `limited-decode` had no jemalloc. With it, as in the node, the initializer matches; without it, it does not. The readers are not affected.
- `limited-decode` and `greeting-decode` get the vendored crates that `shared-encode` names, because their manifests leave the source of Tokio open.
- `evm-decode` has 10 units and no `--target`, as in [operand-content](../RE-006-node115-transport-4of4-dec24-operand-content/README.md).

## Limits

- The separate crate, its unused modules and its unit count are a build device, as the initializer's packet says. What gives the node this split is not known.
- The unit counts and drivers of the reader harnesses are theirs. Outside relocation fields, the seven timed decoders are three
  different pieces of code and the 14 encoders two, so one compiled function stands for several of #115.
- Only the operands to this cell are judged here. The other operands are in the content audits.
- 14 of the 44 operands stay open: 8 to 0x64fdc70, 2 to 0x64f0190 and one each to 0x64f06c0, 0x64965c8, 0x64fdc60 and 0x64fdcb0.

## Ready for the closure

Its `BORROWED` rule treats the 30 operands as different, because reader and initializer had never been compiled together. This packet does that. The
closure belongs to another worker and is not changed.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-build-mode-cell
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # nine programs twice, about two minutes
    python3 -m unittest tests/test_transport_4of4_dec24_build_mode_cell_115.py

[offline.log](offline.log) is the output of the second command.
