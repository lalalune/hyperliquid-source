# RE-009 · contract registry btree helpers: DedupSortedIter::next, bulk_push and the iterator drop (0x14ff980, 0x149c130, 0x148a450)

Linux x86-64 hl-node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The per-chain collect `BTreeMap<EvmChain, BTreeMap<Cid, H160>>::from_iter` at 0x1533700 is registered by
[RE-001-i3917-bridge-arbitrum-contract-registry](../RE-001-i3917-bridge-arbitrum-contract-registry/) (component
bridge, `base/src/cid.rs`). Its call at 0x15338d3 goes to 0x149c130, which calls 0x14ff980. This packet rebuilds
those two and the iterator drop 0x148a450 from that packet's `lto/` crate, **unchanged** (no new source):
[build.sh](build.sh) builds it with rustc 1.95.0, v0 mangling and `-C save-temps`, as that packet's verify.py does.

## Observations (all from [offline.log](offline.log))

| target | bytes | instance | outside relocations | relocation fields bound |
|---|---|---|---|---|
| 0x14ff980..0x14ffd9c | 1,052 | `<DedupSortedIter<EvmChain, BTreeMap<Cid, H160>, vec::IntoIter<..>> as Iterator>::next` | equal | 7/7 |
| 0x149c130..0x149ca27 | 2,295 | `NodeRef<Owned, EvmChain, BTreeMap<Cid, H160>, LeafOrInternal>::bulk_push` | equal | 37/37 |
| 0x148a450..0x148a546 | 246 | `drop_in_place::<DedupSortedIter<EvmChain, BTreeMap<Cid, H160>, vec::IntoIter<..>>>` | equal | 7/7 |

- [match.py](match.py) `--verify` rechecks [match.json](match.json) and [rebuilt.bin](rebuilt.bin) (the objects as
  compiled; no field is filled from the target) without a build. A destination is bound when it is a registered
  node115 window start, a .got entry whose .rela.dyn RELATIVE/GLOB_DAT matches the callee, or a
  `core::panic::Location` whose file text (through its .rela.dyn RELATIVE file pointer), line and column equal the
  rebuilt object's (navigate.rs 600:48 and 198:39, node.rs 240:77, 367:9, 698:9, 1538:13).
- A second build into a fresh directory gives the same bytes and named relocations (`--object`).
- Negative control: the same crate at codegen-units 16 gives bulk_push 2,220 B and the drop 189 B (neither equal);
  DedupSortedIter::next is still 1,052 B and equal there, so that control does not separate the `next` instance.
- Layout seen in the target and explained by the types: 32-byte `(EvmChain, BTreeMap<Cid, H160>)` elements, tag
  byte 0xb = `None` of the peeked element and 0xc = not yet peeked; inner map leaf 0x1a0 B / internal 0x200 B with
  the parent pointer at +0xb0 (11 x 16-byte `Cid` keys first).

## Inferences

- Owner: the bridge contract registry (only caller chain 0x1533700, 0x149c130, 0x14ff980); the code is a
  rust-alloc generic instance, so the windows carry `dependency: rust-alloc` like the registered from_iter.

## Unknowns / limits

- The `--object` check compares v0 symbol names, which carry the crate disambiguator cargo derives from the
  package path; on another checkout path run `--generate` on the fresh build and compare bytes instead.
- 0x1468760 (101 B) has the same bytes as the probe `IntoIter<(EvmChain, BTreeMap<..>)>` drop but calls a
  different element drop (Arc releases), so it is a different type and is not registered here.

Static analysis only; no node or visor binary was executed. MIT.

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x148a450 are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.
