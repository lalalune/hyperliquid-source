# RE-001 · MessagePack writers of the Clearinghouse ReferenceOracle record (p15, #11389)

Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only: the node was
read, never executed. Component `risk` (Clearinghouse Oracle, the owner of the parent writers in
[RE-001-node115-oracle-writers](../RE-001-node115-oracle-writers/README.md)); found on the vendored-crates
p15 part list, where it was allocated by address.

## Result

Four complete `.text` FDEs, 4,090 bytes, newly registered. Each is equal to the rebuild in every byte
outside the compiler relocation fields (`offline.log`):

| ELF VA | Bytes | Parent (only caller) | Serializer | Equal outside relocations | Raw equal |
| --- | ---: | --- | --- | ---: | ---: |
| 0x50bba10 | 859 | 0x5180a30 (call at 0x5180b5e) | borrowed (`to_vec_named` writer) | 803 / 803 | 812 |
| 0x366fbf0 | 859 | 0x38b9390, a copy of 0x5180a30 (call at 0x38b94be) | borrowed | 803 / 803 | 813 |
| 0x50bbd70 | 1186 | 0x5180290 (call at 0x51803f7) | owned `Vec<u8>` | 1130 / 1130 | 1142 |
| 0x366ff50 | 1186 | 0x38b8ee0, a copy of 0x5180290 (call at 0x38b9047) | owned `Vec<u8>` | 1130 / 1130 | 1143 |

The census of `check.py` compares each compiled body with every node FDE of the same size and finds exactly
these two addresses per body. Relocation fields stay masked; their values are not taken from the target.

## Observations (target)

- The parents serialize the Oracle field `ror` by calling these functions. Each writes a struct of three or
  four fields: `cmp [rsi+0x90],1; mov edx,4; sbb edx,0` gives the length, and the last key is written only
  when that word is non-zero.
- Keys (3 bytes each, at 0x79d2a6, 0x79d2a9, 0x79d2ac): `ktm`, `utl`, `roc`; the fourth key is the 4-byte
  `pxdg` at 0x459efc.
- `ktm` (+0x00) and `utl` (+0x20) are map containers with a `BTreeMap` arm (root, height, length) and a
  `VecDeque` arm (niche 2^63 in the capacity word) of 72-byte and 32-byte pairs. Both are written by
  out-of-line `rmp_serde` `collect_seq` instances (0x4164dc0 and 0x4142fe0 from 0x366fbf0, registered
  by [RE-002-i3929-l1map-rmp-sequences](../RE-002-i3929-l1map-rmp-sequences/README.md)), which get a 72-byte
  iterator built in place.
- `roc` (+0x40) goes to an out-of-line writer (0x4208480 from 0x366fbf0); `pxdg` (+0x78) to the map
  writer 0x433da60 (both from 0x366fbf0; the other copies call their own region copies). Its length word at +0x90 decides whether it is written.
- Two more Oracle writer pairs (0x2d18590 / 0x2d18e80) call ror writers of 1,345 and 853 bytes (0x25d5e70,
  0x25d63c0). Those have another shape and are not part of this packet.

## Reproduction

`probe/replies.rs` is the Oracle model of RE-001-node115-oracle-writers with these changes:

- `ReferenceOracle` keeps the key order ktm, utl, roc, pxdg. `ktm` and `utl` are `RingMap`s (`probe/ring.rs`,
  the `ring_map.rs` of RE-002-i3929-l1map-rmp-sequences) that serialize with `collect_seq`; `pxdg` has
  `skip_serializing_if` on emptiness.
- `ReferenceOracleConfigs::serialize` is `#[inline(never)]`.
- `ReferenceOracle` and `Ror` sit in a module of their own, so their code lands in another codegen unit than
  the Oracle writer and keeps the C calling convention (the node returns the result pointer in RAX).
- In `ring.rs`, `RingMap::iter` is `#[inline]` and `serialize` passes the iterator through
  `Some(..).take().unwrap()`.

`ablate.py` removes each of the last four features in turn. Every variant changes the size
(`offline.log`): without the take 887/1214 B, without `#[inline]` 853/1180 B, without `inline(never)`
1325/1687 B, without the module 852/1183 B.

```sh
python3 -B research/work-items/RE-001-p15-reference-oracle-writers/check.py --out $TMPDIR/rop
python3 -B research/work-items/RE-001-p15-reference-oracle-writers/ablate.py
python3 tools/run_tests.py --only tests/test_p15_reference_oracle_115.py
```

`build.sh` needs rustc 1.95.0 and the vendored crates of the repository (offline). It builds the crates of
the RE-006-node115-orderbook-twap-writers harness and then the probe with ThinLTO and 16 codegen units.

## Inferences and limits

- The names `ReferenceOracle`, `ReferenceOracleConfigs`, `Ror` and the key and value types are those of the
  earlier model. Only the keys, the field offsets, the pair sizes and the code shape are observed. The
  attributes listed above are what this probe needs to reproduce the bytes, not a claim about the node source.
- The serializer types come from the entry points of the probe. Those of the node are inferred from the parents.
- No gate changes.
