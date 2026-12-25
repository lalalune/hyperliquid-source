# RE-002 i3929: rmp-serde map sequence serializers with nested values (node 115, partial)

Issue 3929, dependency vendored-crates. Node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Toolchain rustc 1.95.0, release profile (lto = "thin", opt-level 3, overflow-checks, 16 codegen units, jemalloc).
Static analysis only; the node was not executed.

## Question

The node has three groups of uncompared `<&mut rmp_serde::Serializer<W, C>>::collect_seq` functions, in 0x2200000..0x2280000,
0x4120000..0x41a0000 and 0x5270000..0x52f4000. They write an ordered map (`L1Map`, a BTreeMap written as a sequence of pairs)
or an insertion-ordered map as a sequence of `(&K, &V)`. Which layouts and build conditions reproduce them?

## Result (`offline.log`)

38 node 115 functions, 85,350 bytes, agree with 35 compiled rmp-serde bodies: whole FDE extent, every byte outside relocation
fields, and every relocation consistent with one address per compiled symbol (81,723 bytes raw-equal, the rest in relocation
fields). A second build gives the same set. The same harness with one codegen unit gives none of them.

| start | bytes | harness crate |
|---|---|---|
| 0x22086e0 | 2575 | s32x19 |
| 0x220da70 | 2599 | s38x15 |
| 0x2210bf0 | 2042 | s75x16 |
| 0x2212910 | 1976 | s29x17 |
| 0x2214ec0 | 2599 | s68x23 |
| 0x22168c0 | 1445 | s30x4 |
| 0x2222ea0 | 997 | s54x7 |
| 0x2226f60 | 1445 | s34x21 |
| 0x222f370 | 1429 | s38x11 |
| 0x223a070 | 1957 | s22x2, s44x23 |
| 0x223e5e0 | 2575 | s22x2 |
| 0x2240620 | 3962 | s31x9 |
| 0x2241880 | 1441 | s37x8 |
| 0x4137930 | 2599 | s75x10 |
| 0x4144720 | 2575 | s34x20 |
| 0x4146330 | 2599 | s31x19 |
| 0x4150830 | 1424 | s46x6 |
| 0x4183630 | 3962 | s187x1 |
| 0x4187e90 | 2575 | s112x11 |
| 0x4188cf0 | 1976 | s29x17 |
| 0x418d3e0 | 1957 | s22x2, s44x23 |
| 0x5273250 | 2823 | s67x16 |
| 0x5276700 | 2057 | s28x19 |
| 0x5277820 | 2057 | s28x19, s37x10 |
| 0x527d660 | 2799 | s32x22 |
| 0x5280dd0 | 2038 | s32x22 |
| 0x52866d0 | 2799 | s32x22 |
| 0x5289e40 | 2799 | s37x0 |
| 0x5290590 | 2125 | s33x17 |
| 0x52962f0 | 3805 | s32x22, s47x7 |
| 0x529ffb0 | 2823 | s37x0 |
| 0x52a53b0 | 2038 | s37x0 |
| 0x52b5fc0 | 1438 | s28x19, s32x22, s37x10, s47x7 |
| 0x52c1b90 | 1438 | s198x22 |
| 0x52c9980 | 2125 | s33x17 |
| 0x52d4c90 | 2057 | s47x7 |
| 0x52e1d40 | 1959 | s191x22 |
| 0x52ee940 | 1461 | s37x10 |

## Harness

`harness/base` and `harness/vals` come from RE-002-i3929-p20-rmp-pairs. Each other crate holds one struct per pair and writes it
with `rmp_serde::to_vec_named`. `crates.txt` lists the pairs: `K/V` is an `L1Map<K, V>` and an `IxSeq<K, V>` field, `?K/V` only
the L1Map, `!K/V` only the IxSeq, `T` the sub-account tracker (`IxSeq<Addr, Vec<SubAccount>>`, `IxSeq<Addr, Addr>`), `F0`/`F1` a
struct with a flattened field. `Wn` is a struct of n u64 fields, `Sn` a String followed by n - 3 u64 fields, `Kn` an n-byte key.

## Observations

- The third group calls no 713-byte `rmp::encode::write_array_len` (the instance the other groups use). It has the pair header
  0x92 inlined and uses a 735-byte instance. Builds show that instance when `core::slice::copy_from_slice_impl::<u8>` lands in the
  codegen unit of `rmp::encode`, which depends on which other pairs the crate uses.
- A `Vec` value needs another pair with a `Vec` value in the crate, so that `MaybeUnknownLengthCompound<Vec<u8>>::end` stays out of line.
- A struct with a flattened field in the crate makes `UnknownLengthCompound::from(&Serializer<Vec<u8>>)` shared, which fixes the
  order of the config loads around the allocation call.
- `0x221a5c0`, `0x52a0ac0` also agree outside relocations, but a relocation is not consistent with the
  compiled symbols (the stand-in uses one type where the node uses two). They are not credited.

## Inferences and limits

- Element types are layout stand-ins. The bytes fix sizes, field offsets and the kind of element writer, not type names.
- Only published-crate code (rmp-serde) is credited, component foundation.
- Callee identity is checked by relocation consistency, not by callee bytes.
- Crate mixes were found by random search over candidate pairs; many mixes give other inlining choices and no agreement.
- 0x2248b10, 0x413fd30, 0x52a5bb0, 0x41534e0 and 0x418db90 also agree outside relocations and are left to the work items that claimed them.

## Reproduce

    python3 research/work-items/RE-002-i3929-rmp-map-seqs/verify.py              (replay, no compiler)
    python3 research/work-items/RE-002-i3929-rmp-map-seqs/verify.py --build DIR  (rebuild and compare)
    python3 tests/test_i3929_rmp_map_seqs_115.py
