# RE-006 #3911 · Data named by transport functions

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Data windows are registered; no code window and no gate changes.

## Result

64 items of `.rodata` and `.data.rel.ro`, 3,908 bytes, equal #115 ([records.json](records.json),
[compiled.bin](compiled.bin)):

| Kind | Items | Bytes |
| --- | ---: | ---: |
| strings, format pieces and constants | 40 | 1,096 |
| jump tables | 15 | 2,460 |
| pointer items (vtables, panic locations) | 9 | 352 |

They are registered in `research/data-windows/fp-transport-4of4-dec24-data-wave1.json`. No earlier data window covers
any of them.

## Method

[data.py](data.py) takes a rebuilt function whose code equals #115 outside its relocation fields. Each PC32 field of it
that names `.rodata` or `.data.rel.ro` pairs a compiled symbol, constant, string or section with the address the same
field holds in #115. All bytes of the pair must be equal.

- The address comes from the window's own field in #115. This packet shows equal contents at that address; it does not
  predict the address. Blind placement is the subject of the raw-equal packets.
- Jump table entries are computed from the compiled arms at the window's address.
- Pointers are compared with `.rela.dyn`: slot by slot, each addend must be the address of what the compiled slot names.

[verify.py](verify.py) lists the 14 harnesses and the windows taken from each. Twelve are those of earlier packets;
`stream-connect` and `tcp-reports` are registry-free roots under [harness](harness).

## Attribution

Data that library code inlined into a transport function brings along is tagged with that library: 4 items `rust-core`,
3 `rust-std`, 4 `vendored-crates` (anyhow, tokio). The other 53 carry no dependency tag.

## Limits

- Transport functions name 472 addresses in the two sections, and 282 were not registered before this packet. This
  packet does not close that list. `RE-012-i3911-alert-decoder` gives seven more items, but needs a registry-free root
  first.
- Equal data does not complete any `4/4` pillar by itself.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-data-wave1
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 14 harnesses twice, about five minutes
    python3 -m unittest tests/test_transport_4of4_dec24_data_wave1_115.py

[offline.log](offline.log) is the output of the second command.
