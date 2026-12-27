# RE-001: the block builder's empty sink 0x3fbb420 and the take of a simulated loan 0x3f10ac0

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.
- Components are not proved (see Limits). Issues #3918 and #3913.

**Result.** Both complete functions equal the bodies that rustc 1.95.0 emits for the harnesses here: equal length, no difference outside
relocation fields, equal unwind programs and exception tables.

| Function | Bytes | Raw equal | Relocation fields | What it does |
| --- | --- | --- | --- | --- |
| 0x3fbb420..0x3fbb68c | 620 | 535 | 22 | takes `&mut self` and a 992-byte block row by value, releases the row and does nothing else |
| 0x3f10ac0..0x3f10c10 | 336 | 320 | 4 | takes an optional 248-byte result: replaces a 56-byte state, inserts a 176-byte row in a map, returns the amount |

## What the bodies show

- 0x3fbb420 has its row in the second argument and never reads the first. It is reached only through the GOT slot 0x64e6e70, from the block
  builder 0x29a6b90 and from 0x5605ee0. Its body is the drop of a row (header bytes, block body, receipts, system transactions, precompile
  calls) that the [row release](../RE-009-i3910-archive-row-release/) describes at 0x57e3180; that packet found the five bytes by which this
  function differs, all from the argument register. So this is a method with an empty body, not another copy of the drop.
- 0x3f10ac0 returns 0 for tag 2 and changes nothing. Otherwise it drops the old state map, stores the new state (map at +0xb0 of the
  result), inserts the first 176 bytes under the key at +0xe8 and returns the word at +0xf0. If the drop of the old map unwinds, the new
  state is stored all the same.

## Operands

| Node address | Role | Basis |
| --- | --- | --- |
| 0x3da37d0, 0x3da4d20, 0x39403e0, 0x4530ce0, 0x3f33130, 0x3f40070, 0x3f43800 | drops of the row's parts | equal bodies in the harness build |
| 0x3f2e610 | drop of the block body | **by place**; our body has 446 bytes, the node's 429 (the registered copies have both forms) |
| 0x39077c0 | `BTreeMap` `IntoIter::dying_next` | **by place**; our body has 958 bytes, the node's 938 |
| 0x3ce15b0 | insert in the map of rows, `L1Map::insert` | **by place**; our body has 1,242 bytes, the node's 353 |
| 0x1680cab | panic in cleanup | equal body |
| 0x635de30, 0x63f0a50 | `sdallocx`, `_Unwind_Resume` | registered jemalloc function, PLT entry |

## Limits

- Type, field and function names are descriptions. 0x3f10ac0 fixes only the sizes and offsets above; the 176-byte row is modelled as an enum
  with two variants because the test for an absent result is tag 2.
- Components: 0x3fbb420 is registered as `evm` because the block builder calls it, 0x3f10ac0 as `assets` because its two callers 0x2c619b0 and
  0x55debb0 are listed there (RE-001-node115-function-owners, status "lead"). Neither function has a string or a location of its own.
- `insert_fill` and `state_rows` in [take/src/lib.rs](take/src/lib.rs) are build devices: they keep the insert and the map iterator out of
  line. The unit count 16 is one as well; the row harness gives the same body at 8 units.

## Source

`row/hlevm` is taken from [RE-011-node115-evm-block-node-176cc20](../RE-011-node115-evm-block-node-176cc20/). `row/rethp/src/lib.rs` is
`transactions.rs` of [RE-011-evm-tx-collect-1768fe0](../RE-011-evm-tx-collect-1768fe0/); its declarations model the transaction types of the
public crates reth and alloy-consensus (MIT OR Apache-2.0) and use their field names. `row/src/main.rs` declares the block row and the sink.
`take/src/l1_map.rs` and `verify.py` come from [RE-001-node115-template-row-collects](../RE-001-node115-template-row-collects/).

```sh
python3 -B research/work-items/RE-001-node115-block-sink-and-result-take/verify.py --controls
python3 -B tools/run_tests.py --only tests/test_block_sink_and_result_take_115.py
```

[offline.log](offline.log) is the output of the first command: a replay of the stored bodies against the node with corrupted copies as controls.
The stored bodies come from one build of each harness. A second build (`verify.py --rebuild --controls`) has not been run: builds were on
hold on this machine when the packet was finished.
