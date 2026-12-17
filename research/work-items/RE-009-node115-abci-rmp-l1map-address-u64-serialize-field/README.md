# RE-009 · abci: rmp_serde serialize_field for an L1Map<Address, u64> value (0x5678ea0, 271 B)

Status: **matches** at relocation qualification. One window, 271 B: 263 of 263 non-relocation bytes equal, 264 raw-equal
bytes, two 4-byte call fields masked and bound by symbol role. Committed raw log: [offline.log](offline.log).

## Observations (node #115, SHA-256 a6e2897c...5301)

- `0x5678ea0` (271 B FDE) is called from three abci windows: `0x548151a` and `0x54824ca` (the two Exchange
  writer copies, key `user_to_evm_to_l1_wei_remaining`, 31 B, value at Exchange +0x4138) and `0x5674254` (key `put`, 3 B).
  Key pointer and key length are both register arguments.
- The body writes the key through rmp `write_str` (0x57cf860) only when the struct-map flag at serializer +0xb is set,
  then reads the L1Map: capacity word 0x8000000000000000 selects the BTreeMap form (root, height, length), otherwise the
  VecDeque form (cap, ptr, head, len) is split into two slices with 32-byte rows. It stores a 9-word iterator and calls
  `0x52d3e50`, the rmp `collect_seq` that writes each row as a two-element array (per RE-009-node115-rmp-evm-remaining-root).

## Source (probe/app/src/main.rs)

The hcm serialize_field workspace plus:

- `enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }` with a two-variant `L1Iter`,
- `#[inline] fn iter(&self)` and an `IterWrap` newtype; `Serialize` calls `s.collect_seq(IterWrap(self.iter()))`,
- a 20-byte `Address` serialized as lowercase 0x hex through `collect_str`,
- six derive(Serialize) structs whose last field is `L1Map<Address, u64>` under `user_to_evm_to_l1_wei_remaining` or `put`.

rustc 1.95.0, opt-level 3, thin LTO, 16 CGUs, the workspace pins in probe/Cargo.lock.

## Controls (all built, none relocation-qualified)

| Change | Body size |
| --- | --- |
| collect_seq(self.iter()) without IterWrap | 291 B |
| L1Map<Address, u32> rows (24 B) | 280 B |
| no inline hint on L1Map::iter | 291 B |

Without the newtype or the inline hint, LLVM stores only the deque iterator's four words in the small branch.
Native code (and this probe) stores all nine iterator words in both branches.

## Inferences and unknowns

- Inference: the node L1Map serializer wraps its iterator in a newtype before `collect_seq`. The newtype name and the
  Address Display code are not observed; they do not reach this body.
- Not matched: the callee `0x52d3e50` (1321 B native; the probe instance is 1150 B). Its call field is bound by symbol
  role (rmp collect_seq), not by body identity.
- Census: the same 271 B shape also occurs at 0x2ce9040, 0x3d32190 and 0x5678d30. Their collect_seq destinations
  (0x2226580, 0x4155df0, 0x52861a0) differ from 0x52d3e50, so they serialize other row types. They are **not registered**.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-rmp-l1map-address-u64-serialize-field/record.py --out /tmp/l1rec
    python3 research/work-items/RE-009-node115-abci-rmp-l1map-address-u64-serialize-field/register.py
    python3 -m pytest -q tests/test_abci_rmp_l1map_address_u64_serialize_field_115.py

record.py runs `cargo fetch --locked`, then builds with `--offline`; without --write it checks the committed files.
