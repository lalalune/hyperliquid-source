# RE-006 #3911 · The greeting decoder without an added compiler pass

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux, no other compiler flag.
- Claim: the compiled code of 0x2ce1590 (414 bytes) equals #115 outside its six relocation fields, and the unwind record is equal. No registry entry and no
  gate changes.

## Question

[The identity closure](../RE-012-i3911-transport-identity-closure/README.md) keeps 0x2ce1590 open under point 2: its body comes from
[a build](../RE-012-node115-transport-greeting-decode/placed-decoder/README.md) with `-Cno-prepopulate-passes` and a pass list that puts SROA and MemCpyOpt before
the usual ones. With plain rustc, 34 bytes differed. What does the pass stand in for?

## Result

**For a codegen unit.** The pass cleans up the decoders of the two enums before they are inlined into the decoder of the greeting. Thin LTO does the same when
they are compiled in another unit, because each unit is optimised before functions are imported from it. rustc puts a generic function into a unit by the module
that defines it, so the harness has the enums in a module of their own ([types](harness/types/lib.rs)).

| Build, plain rustc | Bytes | Differing instructions |
| --- | ---: | ---: |
| enums beside the greeting, 1 unit | 414 | registers and store order of one error path |
| the same, enough units to split the wire codec off | 392 | many |
| 24 shapes of the source (order of the error's fields, bindings), 1 unit | 414 | the same as in the first row, each time |
| enums in their own module, 4 to 7 units | 414 | 1 store in another place |
| **the same, first field returned with `match` (this packet, 4 units)** | **414** | **0** |

The last step is a choice in the source: `match bool::decode(decoder) { Ok(value) => value, Err(error) => return Err(error) }` instead of `?`. The earlier packet had
found it too. It gives equal code with 4, 5, 6 and 7 units.

The four data operands name the texts `TcpId` and `BroadcastGroup` and the ranges `0..=0` and `0..=1` in #115, as in the source.

## Limits

- Module, number of units and the `match` give the code of #115; that the node has them is not shown.
- `NeighbourOfTheGreeting` is a stand-in. The last unwind record of an object gets four bytes of padding; in #115 this one has none, so another function
  followed. Which one is not known.
- [codec](harness/codec/lib.rs) is the slice specialisation of the earlier packet, not the whole codec. Its decoder of `u32`, called twice, has 236 bytes in this
  kind of build and 243 in #115 (0x2cd79c0); it is matched elsewhere. The two calls are only checked to reach a function start.
- The range `0..=0` is 16 zero bytes. That content fits many addresses, so it does not prove the address 0x4553c0.
- Relocation fields are not placed here.

## Ready for the registry

The row `node115-fp-async-greeting-2ce1590` is in a shard of other workers and is not changed here. "Needs an added compiler pass; ..." can go from it, and so can
its row of `builds.tsv` in the closure.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-greeting-decoder
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, about ten seconds
    python3 -m unittest tests/test_transport_4of4_dec24_greeting_decoder_115.py

[offline.log](offline.log) is the output of the second command.
