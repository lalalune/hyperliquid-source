# RE-001 node #115: derived Clone of the book UntriggeredOrder (partial, 1452 vs 1450 bytes, not matched)

Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Part list rust-core-p06, issue #11390.

**Status: partial. This packet identifies and narrows the two functions. It does not match them and registers no window.**

| node115 | bytes | direct callers (offline.log) |
| --- | ---: | --- |
| `0x5205190` | 1,450 | `BTreeMap::clone_subtree` 0x521c8f0, 0x523b0c0 |
| `0x3916cd0` | 1,450 | `BTreeMap::clone_subtree` 0x3920540, 0x392a5e0; VecDeque iterator folds 0x4509360, 0x450a040, 0x450d2b0, 0x450db20 |

The two bodies are equal after masking addresses and rip displacements (offline.log, "sibling check").

## Observations (disassembly of #115)

- The callers are `clone_subtree` of a `BTreeMap<u64, V>` (leaf node 0x9b0 bytes = parent + 11 u64 keys + 11 values of
  0xd8 bytes), so the function is `<V as Clone>::clone` for a 216-byte `V`. The deque path makes the container an L1Map
  (`Small(VecDeque<(K, V)>) | Large(BTreeMap<K, V>)`).
- clone_subtree 0x3920540 and 0x392a5e0 are called from the registered windows 0x3916060 and 0x39161e0
  (`node115-orderbook-row-clone-39161e0`, "Copy owner before filtered 208-byte row expansion"), the book user state clone.
- `V` is a two-variant niche enum: word 2 at +0 selects the variant whose payload starts at +8; the other variant is dataful at +0.
- Both payloads start with the same 0xb8-byte block: a 16-byte value with a 0/1 tag word @0x0, two 16-byte copies @0x10/@0x20,
  `Vec<u64>` @0x30, a 16-byte copy @0x48, an Option with the niche in a Vec capacity @0x58 whose payload is
  {`Vec` of 32-byte align-8 elements, u64, 20 bytes}, u64 @0x90, u64 @0x98, byte @0xa0, 17 bytes @0xa1, byte @0xb2.
  The dataful variant adds 16 bytes @0xb8 and 16 bytes @0xc8. The other adds a u64 @0xb8 and a u16 @0xc0 (payload offsets).

## Inference: the type

The layout is that of `UntriggeredOrder { TrailingStop(TrailingStopOrder), Trigger(TriggerOrder) }` from the book user
state (`BookUserState.u: L1Map<Oid, UntriggeredOrder>`), with the field names of the state-JSON harness
([book.rs](../RE-001-node115-state-json-readers/harness/l/src/book.rs), records.rs): OrderCore = timestamp, sz, reduce_only,
Relationships {children: Vec<Oid>, parent, sibling} @0x10, OrderDescription @0x48, Option<Cloid> @0xa1,
Option<OrderBuilderInfo {Address, Decibps, Vec<BuilderShare>}> @0x58, Side @0xb2, limit_px @0x90. TriggerOrder = {core,
Trigger {is_market, trigger_px, tpsl}}. TrailingStopOrder = {a: Option<Px>, b: Option<Px>, core, r: RetraceLimit}.
rustc field ordering (alignment group, then larger niche, then declaration order) gives exactly the #115 offsets
only if `Px` holds a `NonZeroU64` (limit_px sorts before the plain u64 @0x98 and `Option<Px>` is 8 bytes) and
OrderCore's first field is 16 bytes with a 0/1 tag (modelled as `timestamp: Option<u64>`). These two are inferences,
not observations. The compile-time asserts in `probe/rec/src/lib.rs` pin every offset.

## Result

`<rec::UntriggeredOrder as Clone>::clone` is 1,452 bytes against 1,450 (offline.log). The differing mnemonics (18 lines)
are all the copy of OrderCore's first field in the Trigger variant: #115 copies the tag word and the value with two
scalar moves each way, the probe with one SSE load and store. The other differing lines are register and stack slot
choices. These variants of that field gave the same 1,452 bytes: `Option<u64>`, `Option<newtype without Copy>`,
a two-payload enum with and without Copy, and declaring `sz` first.

Lessons for similar clones (each one moved the probe length; intermediate builds, not in offline.log):
`BuilderShare` must be Copy (else an element loop instead of memcpy); Vec elements of 32 bytes are align 8; the nested
real structs (Relationships, OrderBuilderInfo, Trigger) give the #115 load placement. An earlier flat stand-in only
got it with a `Cell`, which the real model does not need.

## Next step

Find a type for OrderCore's first field that #115 copies as two scalars, or take that field's real type from the book
order decoders. The book-order JSON decoders in the harness only say `timestamp: u64`.

## Reproduce

    bash research/work-items/RE-001-node115-rust-core-p06-u64-record-clone/build.sh OUT
    bash research/work-items/RE-001-node115-rust-core-p06-u64-record-clone/compare.sh OUT
    python3 research/work-items/RE-001-node115-rust-core-p06-u64-record-clone/callers.py 0x5205190 0x3916cd0 0x3920540 0x392a5e0
