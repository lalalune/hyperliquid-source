# RE-006 #3911 · Eleven channel constructors from unmodified Tokio, without compiler flags

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux. No `-Cllvm-args`.
- Claim: with the **unmodified Tokio 1.53.1**, the compiled code of eleven functions equals #115 outside relocation fields, and their unwind
  records and exception tables are equal. No registry entry and no gate changes here.

## Question

[residual-stream-channels](../RE-001-node115-residual-stream-channels/README.md) compiles these functions with an edited Tokio and, in two separate builds,
`-import-instr-limit=500` and `-inline-threshold=800`. Which of the three does #115 need?

## Result

**None.** All eleven (0x2cee240 to 0x2ceeea0, 514 bytes each, and 0x2cef0b0 to 0x2cef6e0, 517 bytes each) come out of one program, 5,666 bytes
([records.json](records.json), [results.tsv](results.tsv)). What the edit and the flags stood in for:

| Feature of #115 | Needs |
| --- | --- |
| the failure path of the first block comes after those of the channel and the counter | **a boxed value of size zero in the unit of the constructors** |
| order of the stores that build the channel | Tokio's constructor code in the unit of the caller |
| the landing pad calls the drop function of the whole `ArcInner` | that drop function in another unit |

The program has one closure without captures behind `Box<dyn Fn()>`. Two units with ten unrelated functions give all three features; three units with 40
or 80 do as well.

## Why a zero-sized box moves the failure paths

An earlier version of this packet said that a cold mark was missing on the branch in Tokio's `Block::new`, and hid the call to `handle_alloc_error` behind a
pointer. That was wrong: the mark of the block is there, and the other two branches are heavier.

1. `Box::new`, and so `Arc::new`, allocates through one helper that tests `size == 0` first. The block is allocated directly.
2. LLVM merges the sizes that all callers in the unit pass. If none is zero, the test is removed, and all three null checks keep the weight 1 to 2000.
   The first in the code then comes first.
3. If one caller passes zero, the test stays. When LLVM threads the zero case past the null check, it computes the weight of the check again:
   1717128 to 2145766520, or 1 to 1250. The paths of the channel and the counter now count as more likely than that of the block and come before it.

The trace is hyper's `dispatch::channel` at 0x2ccd860, which [hyper-dispatch-channel](../RE-002-hyper-dispatch-channel/README.md) matches with unmodified
Tokio. Built again for this packet it had 0 differences; its optimized IR has the weight of step 3 on the channel and 1 to 2000 on the block, and an
argument range that starts at 0. That build needs crates from a registry and is not part of this packet.

[without.json](without.json) is the control: the same program without the closure. With the unmodified Tokio in the same layout, all eleven have the right
size and differ in one thing: the three instructions of the block's failure path stand before the other two paths.

## Limits

- Which value of size zero the unit of #115 boxes is not known. The closure `hook` is a stand-in; it is not claimed as code of the node.
- Payload types, names and the metering struct are models with the sizes of #115. The number of units and the unrelated functions are choices of the harness.
- The allocator is a shim with jemalloc's signatures. A trial with the vendored tikv-jemallocator 0.6.0, without the closure, left the failure paths where
  the shim has them.
- Relocation fields are not placed here; [raw-equal wave 6](../RE-006-node115-transport-4of4-dec24-raw-equal-wave6/README.md) did that for these functions.

## Ready for the registry

The rows are in shards of other workers and are not changed here. For these eleven, "an edited library source", `-import-instr-limit=500` and
`-inline-threshold=800` can go from the labels and from `builds.tsv` of [the closure](../RE-012-i3911-transport-identity-closure/README.md). With
[lz4-release](../RE-006-node115-transport-4of4-dec24-lz4-release/README.md), [peer-ip-serializer](../RE-006-node115-transport-4of4-dec24-peer-ip-serializer/README.md)
and [greeting-decoder](../RE-006-node115-transport-4of4-dec24-greeting-decoder/README.md), each of the 16 bodies that keep its point 2 open has a build
from unmodified libraries without an added pass.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-channel-constructors
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both programs twice, about fifteen seconds
    python3 -m unittest tests/test_transport_4of4_dec24_channel_constructors_115.py

[offline.log](offline.log) is the output of the second command.
