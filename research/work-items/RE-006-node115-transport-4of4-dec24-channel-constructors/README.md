# RE-006 #3911 · Eleven channel constructors without compiler flags

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux. No `-Cllvm-args`.
- Claim: with **one changed expression in Tokio 1.53.1**, the compiled code of eleven functions equals #115 outside relocation fields, and their unwind
  records and exception tables are equal. No registry entry and no gate changes. Point 2 of the identity closure stays open for them.

## Question

[residual-stream-channels](../RE-001-node115-residual-stream-channels/README.md) compiles these functions with an edited Tokio and, in two separate builds,
`-import-instr-limit=500` and `-inline-threshold=800`. Which of the three does #115 need?

## Result

**Neither flag.** All eleven (0x2cee240 to 0x2ceeea0, 514 bytes each, and 0x2cef0b0 to 0x2cef6e0, 517 bytes each) come out of one program, 5,666 bytes
([records.json](records.json), [results.tsv](results.tsv)). What the flags stood in for is the layout:

| Feature of #115 | Needs |
| --- | --- |
| order of the stores that build the channel | Tokio's constructor code in the unit of the caller |
| the landing pad calls the drop function of the whole `ArcInner` | that drop function in another unit |

Two codegen units with ten unrelated functions give both. So do three units with eighty.

**The edit is still needed.** With the unmodified Tokio in the same layout, all eleven have the right size and differ in one thing: the three instructions
that report a failed allocation of the first block come before the other two failure paths instead of after them ([stock.json](stock.json), built and
checked by `--rebuild`).

The compiler marks a branch as unlikely if it leads to a call of a `#[cold]` function. `Block::new` of Tokio calls `handle_alloc_error` that way, and the
two `Arc::new` do as well. In #115 the block is where it goes without the mark. The edit calls the same function through a pointer, which hides the
attribute. **It is not known what removes the mark in the node.** The edit is a probe, not a claim about its source.

## Tried without success for the mark

All with the unmodified Tokio; none moves the failure path:

- 69 layouts: 2 to 8 units with 0 to 80 unrelated functions, and 1 to 16 units with 0 to 200 and a `send` for each payload
- Tokio at opt-level 0, 1, 2 and `s`, with incremental compilation, debug assertions, no overflow checks, 1 codegen unit, bitcode in the object
- debug info 1 and 2 and frame pointers in all crates

`block.rs` is the same file in Tokio 1.52.3 and 1.53.1, and 247 Locations of #115 fit only 1.53.1, so another release does not explain it.

## Limits

- Payload types, names and the metering struct are models with the sizes of #115. The number of units and the unrelated functions are choices of the harness.
- Relocation fields are not placed here; [raw-equal wave 6](../RE-006-node115-transport-4of4-dec24-raw-equal-wave6/README.md) did that for these functions.

## Ready for the registry

The rows are in shards of other workers and are not changed here. `-import-instr-limit=500` and `-inline-threshold=800` can go from their labels and from
`builds.tsv` of [the closure](../RE-012-i3911-transport-identity-closure/README.md). "Needs an edited library source" has to stay.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-channel-constructors
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both Tokio variants twice, about ten seconds
    python3 -m unittest tests/test_transport_4of4_dec24_channel_constructors_115.py

[offline.log](offline.log) is the output of the second command.
