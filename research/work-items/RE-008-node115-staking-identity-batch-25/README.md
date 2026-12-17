# RE-008-node115-staking-identity-batch-25

Nine complete `L1Map::from_iter` monomorphizations in node `#115`
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) from the
`staking` inventory (`0x3bcb550..0x3bcc709`), independently reconstructed in
`probe.rs` (zero external `crates.io` dependencies) and compiled with
`rustc +1.95.0 --edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Crelocation-model=pic`:

| Function | `#115` VA range | Size | Relocs | Non-reloc diffs |
| --- | --- | ---: | ---: | ---: |
| `l1map_from_iter_k32_u64_72` | `0x3bcb550..0x3bcb6b7` | 359 B | 8 | 0 |
| `l1map_from_iter_k32_u64_120` | `0x3bcb810..0x3bcb99e` | 398 B | 8 | 0 |
| `l1map_from_iter_addr_u64_80a` | `0x3bcb9a0..0x3bcbb02` | 354 B | 8 | 0 |
| `l1map_from_iter_btree_u64` | `0x3bcbde0..0x3bcbf63` | 387 B | 8 | 0 |
| `l1map_from_iter_vec_u64_24` | `0x3bcbf70..0x3bcc17a` | 522 B | 7 | 0 |
| `l1map_from_iter_drop200_72a` | `0x3bcc180..0x3bcc2da` | 346 B | 11 | 0 |
| `l1map_from_iter_drop200_72b` | `0x3bcc2e0..0x3bcc43a` | 346 B | 11 | 0 |
| `l1map_from_iter_addr_u64_80b` | `0x3bcc440..0x3bcc5a2` | 354 B | 8 | 0 |
| `l1map_from_iter_addr_u64_64` | `0x3bcc5b0..0x3bcc709` | 345 B | 8 | 0 |
| **Total** | **9 complete FDEs** | **3,411 B** | **77** | **0** |

## Semantics

Every FDE is a monomorphization of `FromIterator<(K, V)> for L1Map<K, V>`:
1. Collect iterator items into `Vec<(K, V)>`.
2. Stable-sort by key (`vec.sort_by(|(a, _), (b, _)| a.cmp(b))` via Rust 1.95 `driftsort`).
3. Deduplicate adjacent equal keys keeping the last value via `vec.dedup_by` with `std::mem::swap(a, b)` (matching `dedup_address_pairs` from batch 24).
4. Convert to `L1Map::Large(BTreeMap)` when `vec.len() > 64`, otherwise `VecDeque::from(vec)` followed by `shrink_to_fit()` (`L1Map::Small`).

## Verification

```bash
python3 research/work-items/RE-008-node115-staking-identity-batch-25/verify.py
python3 -m unittest tests/test_node115_staking_identity_batch_25.py
```

The verifier performs deterministic double-build, checks all 11 `R_X86_64_RELATIVE`
GOT slots in `#115`, compares all 3,103 non-relocation bytes, and verifies byte,
relocation-destination, and source-mutation negative controls.
