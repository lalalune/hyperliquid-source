# RE-002 i3929 p20: rmp-serde pair-element writers with both tuple paths inlined (node 115, partial)

Issue 11389 (module issue for 3929), part vendored-crates-p20. Node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Toolchain rustc 1.95.0, release profile
(lto = "thin", opt-level 3, overflow-checks, 16 codegen units, jemalloc). Static analysis only; the node was not executed.

## Question

`MaybeUnknownLengthCompound::serialize_element::<(&K, &V)>` (rmp-serde 1.3.0) writes one map entry of an L1Map or
IndexMap sequence as a two-element tuple. In node 115 the 783-byte form 0x5306490 (direct callers 0x5290ecd in the
registered IndexMap sequence 0x5290de0 and 0x52d8399 in the L1Map sequence 0x52d81d0) inlines `<(T0, T1)>::serialize`
on both the direct and the buffered path and writes the array header 0x92 straight into the `Vec<u8>`. Its key element
writer (0x531fe80, 357 B) hex-encodes 20 bytes into a 42-byte buffer, and its value element writer (0x53240d0, 314 B)
calls `write_str` on a `String`. Which source and build reproduce it?

## Result (`offline.log`)

Three uncompared node 115 functions agree with compiled rmp-serde code outside the relocation fields. Two compiled bodies
were used, 2,089 bytes in all, 1,941 raw-equal and 148 in relocation fields:

| start | bytes | stand-in pair | harness crate |
|---|---|---|---|
| 0x5306490 | 783 | `(Addr(H160), String)`, `write_array_len(_, 2)` inlined | `c10` |
| 0x227df20 | 653 | 8-byte key and value class, `write_array_len` called | `s7` or `s8` |
| 0x41ac410 | 653 | same compiled body as 0x227df20 | `s7` or `s8` |

Two builds give 3 of 3. The same harness built with one codegen unit gives 0 of 3. `overlaps.py` reports 0 overlaps.
None of the three extents was registered before. Only 0x5306490 is on this part's list; the two 653-byte functions were
found by the census over every uncompared function.

## Observations

- `harness/base` and `harness/vals` are copied unchanged from RE-002-i3929-rmp-pair-element. Each crate `c10`, `s7` and
  `s8` defines, per key/value pair, a struct with an `L1Map<K, V>` and an `IxSeq<K, V>` field, written with
  `rmp_serde::to_vec_named`.
- Adding a struct that holds `Vec<S>` (as the earlier packet does) makes rustc inline the pair writer into
  `collect_seq` (793 to 844 bytes) and keeps the direct `<(T0, T1)>::serialize` out of line; the pair writer is then
  404 bytes and does not agree. Without that struct the pair writer stays out of line and inlines both tuple paths, as
  in node 115. (Exploratory builds, not logged here.)
- `write_array_len(_, 2)` is inlined only in crate `c10` (10 pairs). That crate's own `write_array_len` instance is
  735 bytes, the size of node 115's out-of-line 0x57ceba0. Crates with 1 to 5, 7 or 14 pairs, and eight 11-pair variants
  of `c10`, got 713- and 291-byte instances and call the function (exploratory builds, not logged here).
- `verify.py` is the earlier packet's, with the shard changed to `research/byte-windows/dep-vendored-crates-p20.json`.

## Inferences and limits

- Key and value types are layout stand-ins. The bytes fix the key's 42-byte hex buffer and the value's `write_str`
  call but not their names. The 653-byte class is not identified beyond its layout.
- Only published-crate code (rmp-serde) is credited, as `dependency vendored-crates`, component foundation.
- Callee identity is checked by relocation consistency, not by callee bytes.
- The codegen-unit explanation for the 735-byte instance is an inference from sizes; it was not traced with cgusim.

## Lead (not registered)

0x5305ca0 and 0x53067a0 (1,470 B each; values written out of line by the `EthEventId` and `OraclePxs` serializers) are the
same pair writer with a value type used by one pair only. A stand-in with an `inline(never)` value serializer gave
1,472 bytes in an exploratory build; the remaining difference is the inlined 0x92 header, which again needs the
735-byte `write_array_len` unit.

## Reproduce

    python3 research/work-items/RE-002-i3929-p20-rmp-pairs/verify.py              (replay, no compiler)
    python3 research/work-items/RE-002-i3929-p20-rmp-pairs/verify.py --build DIR  (rebuild and compare)
    python3 tests/test_i3929_p20_rmp_pairs_115.py
