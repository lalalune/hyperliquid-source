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
| 0x3da37d0, 0x39403e0, 0x4530ce0, 0x3f33130, 0x3f40070 | drops of the row's parts | equal bodies in the harness build |
| 0x3da4d20, 0x3f43800 | drop of the elements of the system transactions, and drop of that whole vector | equal bodies, but of the **stand-in wrapper `Entries`** (see Limits) |
| 0x3f2e610 | drop of the block body | **by place**; our body has 446 bytes, the node's 429 (the registered copies have both forms) |
| 0x39077c0 | `BTreeMap` `IntoIter::dying_next` | **by place**; our body has 958 bytes, the node's 938 |
| 0x3ce15b0 | insert in the map of rows, `L1Map::insert` | **by place**; our body has 1,242 bytes, the node's 353 |
| 0x1680cab | panic in cleanup | equal body |
| 0x635de30, 0x63f0a50 | `sdallocx`, `_Unwind_Resume` | registered jemalloc function, PLT entry |

## Limits

- `Entries` in [row/src/main.rs](row/src/main.rs) is a wrapper made for this project: a `Vec<ManuallyDrop<T>>` whose `Drop::drop` is `#[inline(never)]` and calls `drop_in_place` on the
  slice. The row's system transactions use it in place of a `Vec`. In our build 0x3da4d20 is `<Entries<SystemTx> as Drop>::drop` and 0x3f43800 is the drop glue of `Entries<SystemTx>`.
  The registry has 0x3da4d20 as an exact copy of `Drop::drop` of the archive block's vector of system transactions. The packet the wrapper comes from,
  [RE-011-evm-archive-row-drop-230e6e0](../RE-011-evm-archive-row-drop-230e6e0/), found other lengths with a plain `Vec` for its function and calls the exact wrapper an inference.
  No build with a plain `Vec` is recorded here.
- Two things in the row harness are build devices and no claims about the node: the exported static `SKIP`, which keeps the method `skip` as a function of its own, and the list of 13 drop
  roots in `main()`, which gives the drops of the row's parts further users.

- Type, field and function names are descriptions. 0x3f10ac0 fixes only the sizes and offsets above; the 176-byte row is modelled as an enum
  with two variants because the test for an absent result is tag 2.
- Components: 0x3fbb420 is registered as `evm` because the block builder calls it, 0x3f10ac0 as `assets` because its two callers 0x2c619b0 and
  0x55debb0 are listed there (RE-001-node115-function-owners, status "lead"). Neither function has a string or a location of its own.
- `insert_fill` and `state_rows` in [take/src/lib.rs](take/src/lib.rs) are build devices: they keep the insert and the map iterator out of
  line. The unit count 16 is one as well; the row harness gives the same body at 8 units.

## Source

`row/hlevm` is taken from [RE-011-node115-evm-block-node-176cc20](../RE-011-node115-evm-block-node-176cc20/). `row/rethp/src/lib.rs` is
`transactions.rs` of [RE-011-evm-tx-collect-1768fe0](../RE-011-evm-tx-collect-1768fe0/). `row/src/main.rs` is `roots.rs` of
[RE-011-evm-archive-row-drop-230e6e0](../RE-011-evm-archive-row-drop-230e6e0/) with four of its drop roots removed and the module `sink` added.
`take/src/l1_map.rs` and `verify.py` come from [RE-001-node115-template-row-collects](../RE-001-node115-template-row-collects/), `take/src/jem.rs` too, unchanged from its `harness/src/jem.rs`; it restates
the flag logic and calls of tikv-jemallocator 0.6.0 (MIT OR Apache-2.0).

Parts of `row/rethp/src/lib.rs` are adapted from published crates. They were compared with the crate files on 2026-12-26:

- `struct Bytes` and `impl Drop for Bytes` are those of bytes 1.11.1, `src/bytes.rs` (MIT, [text](row/LICENSE-bytes-MIT)). `Vtable` has upstream's members `clone`, `is_unique` and `drop` with
  the same signatures; the other two are named `to_vec` and `to_mut` here, `into_vec` and `into_mut` there, and the last one returns another type.
- `TxLegacyWire`, `TxEip2930Wire`, `TxEip1559Wire`, `TxEip4844Wire` and `TxEip7702` have the fields of `TxLegacy`, `TxEip2930`, `TxEip1559`, `TxEip4844` and `TxEip7702` of alloy-consensus 2.1.1
  (`src/transaction/`) in the same names and order, with `u64` for `ChainId`. `Signed` has the three fields of its `Signed`.
- `Authorization` and `SignedAuthorization` have the fields of alloy-eip7702 0.6.3 (`src/auth_list.rs`), with `u8` for `U8`. `AccessListItem`, `TxKind` and `Signature` have the members of the types
  of the same names in alloy-eip2930 and alloy-primitives, `Withdrawal` those of alloy-eips 2.1.1.

alloy is MIT OR Apache-2.0 ([text](row/LICENSE-alloy-MIT)), and so is the alloy-rs/eips repository of alloy-eip7702 and alloy-eip2930 ([text](row/LICENSE-alloy-eips-MIT)). The adapted parts keep
those terms. The `Wire` enums and the conversions are modelled on reth's types; they were not compared with reth source. How the text came into the earlier packets is not recorded.

```sh
python3 -B research/work-items/RE-001-node115-block-sink-and-result-take/verify.py --controls
python3 -B tools/run_tests.py --only tests/test_block_sink_and_result_take_115.py
```

[offline.log](offline.log) is the output of the first command: a replay of the stored bodies against the node with corrupted copies as controls.
The stored bodies come from one build of each harness. A second build (`verify.py --rebuild --controls`) has not been run: builds were on
hold on this machine when the packet was finished. The header lines of `row/src/main.rs` and `row/rethp/src/lib.rs` were changed after that build; no code line changed.
