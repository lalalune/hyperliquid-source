# RE-002 #3929: rmp-serde sequence writers over L1Map pairs (#115)

83 complete functions of node #115 (146,314 bytes) are equal, outside their relocation
fields, to functions compiled from the published rmp-serde 1.3.0 source. All are
`<&mut Serializer<W, C> as Serializer>::collect_seq` with `W = &mut Vec<u8>`: 54 in
`0x412a550..0x4198940` and 29 in `0x21fd890..0x2265670`.
The harness also matches 22 more writers of the `0x22` group, but those were registered first by
`research/work-items/RE-002-i3929-rmp-seq-layouts` and are left out here.

All 83 also load the panic location
`/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/encode.rs:525:17`.

## Method

1. `harness/` calls `rmp_serde::to_vec` and `to_vec_named` for structs with map fields whose iterator yields `(&K, &V)` pairs. It is built with rustc 1.95.0,
   opt-level 3, overflow checks and thin LTO (`build.sh`).
2. `census.py --generate` compares every compiled function with every #115 function of the
   same size that no other window covers. A match needs a complete FDE and equality of
   every byte outside the compiler's relocation fields.
3. Each relocated operand is then predicted from the other matched functions that refer to
   the same symbol in the same harness crate, never from the function itself. Where those
   agree on one address, the operand is written into the body and must be equal. All other
   operands stay masked.

Result: 1,691 operands predicted and equal, 109 ambiguous, 136 without another reference and
38 predicted wrongly. The last three groups are left masked. 145,384 of 146,314 bytes are
equal after this step (139,100 before), and 6 functions have no masked operand left.

## Limits

- Operand values come from other functions of the target. Nothing is linked, so this does
  not show which function each call reaches.
- Containers, keys and values are stand-ins chosen by layout. The Hyperliquid types behind
  each function are not identified, and several functions can share one compiled body
  (61 distinct bodies for 83 functions).
- The two regions need two iterators. The `0x22` group matches `l1_map.rs` (a
  `vec_deque::Iter` or `BTreeMap` iterator). The `0x41` group matches `ring_map.rs`, a
  two-slice ring iterator written for this packet. Why they differ is not known.
- The match depends on how rustc splits each harness crate into codegen units. The six
  crates are therefore fixed compositions; adding a type to one can lose matches.
- Exception tables (LSDA) are not compared.

`offline.log` has the commands and their output. The test is
`tests/test_dep_rmp_l1map_sequences_115.py`.
