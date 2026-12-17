# RE-002-node115-sysroot-btree-sort-wave1

Zero-external-dependency `rustc 1.95.0` ThinLTO sysroot rebuild matching previously unregistered `rust-alloc` (`alloc::collections::btree::{node,append,map,entry}`) and `rust-core` (`core::slice::sort::shared::{pivot,smallsort}`) FDEs in Linux x86-64 **hl-node #115**.

## Scope & Target

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Registered shard:** `research/byte-windows/dep-sysroot-btree-sort-w1.json`
- **Dependencies:** `rust-alloc` and `rust-core` only (`0` crates.io / git dependencies in `Cargo.lock`; only local `jem_abi` allocator ABI shim).
- **Qualification gates:** Complete `.eh_frame` FDEs, `0` non-relocation byte diffs, `0` relaxations, `>= 36` literal bytes per FDE, `check_location_proof` verified, byte-for-byte identical across two independent clean empty-`CARGO_HOME` offline builds (`b1` and `b2`).

## Totals

| Metric | Value |
| --- | --- |
| Complete disjoint FDEs | `41` |
| Matched `.text` bytes | `14,477` |
| Raw-equal bytes | `13,394` (92.52%) |
| Unique shapes | `30` |
| `rust-alloc` | `30` FDEs / `12,129` B (`11,125` B raw-equal) |
| `rust-core` | `11` FDEs / `2,348` B (`2,269` B raw-equal) |

## Largest Matched FDEs

| Address | Bytes | Raw-Equal | Dependency | Build | Symbol |
| --- | ---: | ---: | --- | --- | --- |
| `0x34f08c0` | `3704` | `3487` | `rust-alloc` | `sort_u16` | `_ZN5alloc11collections5btree4node210Handle$LT$alloc..collections..btree..node..NodeRef$L` |
| `0x356a7d0` | `1844` | `1742` | `rust-alloc` | `mega` | `_ZN5alloc11collections5btree6append178_$LT$impl$u20$alloc..collections..btree..node..Nod` |
| `0x3709c50` | `590` | `542` | `rust-alloc` | `sort_u16` | `_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h3fe` |
| `0x370b790` | `467` | `423` | `rust-alloc` | `mega` | `_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h702` |
| `0x370dcc0` | `467` | `423` | `rust-alloc` | `mega` | `_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h702` |
| `0x26da020` | `430` | `378` | `rust-alloc` | `sort_u16` | `_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h544` |
| `0x51f0490` | `373` | `329` | `rust-alloc` | `mega` | `_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h820` |
| `0x3900b00` | `335` | `327` | `rust-alloc` | `mega` | `_ZN5alloc11collections5btree3map25BTreeMap$LT$K$C$V$C$A$GT$6insert17h007b916d0a3a04bfE` |
| `0x4e64e60` | `300` | `292` | `rust-core` | `sort_u2` | `_ZN4core5slice4sort6shared5pivot11median3_rec17h439d27018783ace2E` |
| `0x247d030` | `268` | `240` | `rust-alloc` | `sort_u16` | `_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops` |
| `0x524c5a0` | `268` | `240` | `rust-alloc` | `sort_u16` | `_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops` |
| `0x5bd0980` | `248` | `239` | `rust-core` | `sort_u2` | `_ZN4core5slice4sort6shared9smallsort25insertion_sort_shift_left17hd52a44d8b7082fc1E` |

## Reproduction & Verification

```bash
CARGO_HOME=$(mktemp -d) bash research/work-items/RE-002-node115-sysroot-btree-sort-wave1/build.sh work/sysroot_w1_b1
CARGO_HOME=$(mktemp -d) bash research/work-items/RE-002-node115-sysroot-btree-sort-wave1/build.sh work/sysroot_w1_b2
python3 research/work-items/RE-002-node115-sysroot-btree-sort-wave1/census.py --self-test
python3 -m unittest tests.test_node115_sysroot_btree_sort_wave1
```
