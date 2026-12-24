# RE-001 node #115: derived Clone of the book UntriggeredOrder (0x5205190, 0x3916cd0)

Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Part list rust-core-p06, issue #11390.

**Result.** One rustc 1.95.0 function, `<rec::UntriggeredOrder as Clone>::clone`, is relocation-qualified against two
complete #115 FDEs: every byte outside the 14 relocation fields of each body is equal (`census.py --verify`, offline.log).

| start | end | bytes | raw-equal | relocation fields | direct callers |
| --- | --- | ---: | ---: | ---: | --- |
| 0x3916cd0 | 0x391727a | 1,450 | 1,395 | 14 | `BTreeMap` clone_subtree 0x3920540, 0x392a5e0; VecDeque iterator folds 0x4509360, 0x450a040, 0x450d2b0, 0x450db20 |
| 0x5205190 | 0x520573a | 1,450 | 1,395 | 14 | `BTreeMap` clone_subtree 0x521c8f0, 0x523b0c0 |

2,900 bytes, 2,790 raw-equal, newly registered in `research/byte-windows/rust-core-p06-untriggered-order-clone.json`
(component `orderbook`, first-party; neither extent was registered on main before). The relocation fields are
GOT calls (malloc, memcpy, free, alloc error) and `_Unwind_Resume`; `census.py` checks each referent
(operand checks of RE-010-alt-trading-state-json-decoders/census.py). A second fresh build gives the same body
(`--verify --rebuild` in offline.log).

## Owner (observations)

- The callers are `clone_subtree` of a `BTreeMap<u64, V>` (leaf node 0x9b0 bytes = parent + 11 u64 keys + 11 values of
  0xd8 bytes) and the iterator folds of a `VecDeque<(u64, V)>`: an L1Map. clone_subtree 0x3920540 and 0x392a5e0 are
  called from 0x3916060 and 0x39161e0, the registered book user state clone
  (`node115-orderbook-row-clone-39161e0`).
- `V` is a two-variant niche enum: word 2 at +0 selects the variant whose payload starts at +8 (0xc8 bytes); the
  other is dataful at +0 (0xd8 bytes). Both start with the same 0xb8-byte block.

## The type (inference)

`UntriggeredOrder { Trigger(TriggerOrder), TrailingStop(TrailingStopOrder) }`, the value of `BookUserState.u`, with
type and field names and their order from the state-JSON harness
([book.rs](../RE-001-node115-state-json-readers/harness/l/src/book.rs), records.rs). OrderCore: timestamp @0x98, sz @0x0,
reduce_only @0xa0, Relationships {children: Vec<Oid>, parent, sibling} @0x10, OrderDescription @0x48,
Option<Cloid> @0xa1, Option<OrderBuilderInfo {Address, Decibps, Vec<BuilderShare>}> @0x58, Side @0xb2, limit_px @0x90.
TrailingStopOrder: a, b: Option<Px> @0xc8/@0xd0, core @0, RetraceLimit @0xb8. Compile-time asserts in
`probe/rec/src/lib.rs` pin these offsets. Where the harness does not fix the machine type, these were inferred from
the #115 code. Each one was needed for the match:

| inferred | why |
| --- | --- |
| `Px(NonZeroU64)` | limit_px sorts before the plain timestamp; `Option<Px>` is 8 bytes |
| `BuilderShare` is Copy | its Vec is cloned with memcpy, not an element loop |
| OrderCore.sz: 16 bytes, 0/1 tag word + a pointer-typed word (stand-in `enum SzWord { A(&u64), B(&u64) }`) | #115 copies the two words as two scalars; with two u64 words LLVM merges them into one SSE copy |
| TriggerOrder = {core, is_market_and_tpsl: u16, trigger_px: Px} | a 3-field `Trigger` struct goes through a memory temporary (one 16-byte copy); #115 stores a u64 and a u16 |
| variant order Trigger, TrailingStop | stack slot order of the two arms (the harness lists TrailingStop first) |

The label says that some scalar types are inferred. The real `sz` type and the real form of the trigger fields are
still open questions; with these stand-ins the compiled clone equals the #115 code.

## Reproduce

    bash research/work-items/RE-001-node115-rust-core-p06-u64-record-clone/build.sh OUT
    cd research/work-items/RE-001-node115-rust-core-p06-u64-record-clone
    python3 census.py --write OUT/release/deps
    python3 census.py --verify --rebuild OUT/release/deps
    bash compare.sh OUT          (from the repository root; normalized disassembly diff)
    python3 callers.py 0x5205190 0x3916cd0 0x3920540 0x392a5e0

Test: `tests/test_rust_core_p06_untriggered_order_clone_115.py`.
