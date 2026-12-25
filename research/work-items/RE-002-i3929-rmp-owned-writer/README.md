# RE-002 i3929: rmp-serde sequence serializers with an owned Vec<u8> writer

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).
Static analysis only. The captured node was not executed.

## Question

Shapes of `<&mut rmp_serde::Serializer<W, C>>::collect_seq` stayed unmatched although several element layouts
were already reproduced for another writer: 767 bytes (6 copies, 0x220c380 ...) and 777 bytes (9 copies, 0x2215d60 ...).
The closest earlier builds differed only in the offsets of the serializer's config bytes (`[rsi + 0x1c]`,
`[r15 + 0x18]` ... in node 115 against `+0xc`, `+0x8` in the build). That points at a writer of 24 bytes held inside
the serializer: `Serializer<Vec<u8>>` by value, as in `Serializer::new(Vec::new())` ... `into_inner()`, instead of the
`Serializer<&mut Vec<u8>>` that `rmp_serde::to_vec` / `to_vec_named` build. (That near miss was an exploratory build
and is not part of the log.)

## Observations (`offline.log`)

- `harness/` serializes stand-in structs through `Serializer::new(Vec::new())` held by value (crates o0n, o0t with
  `with_struct_map()`; o1n and s0..s5 without). `verify.py --build` compares every compiled function of a published
  crate (rmp-serde, serde_core) with each node 115 function that has no window yet: whole FDE extent equal outside
  relocations, at least 128 fixed bytes, every relocation consistent with the compiled symbol.
- 61 node 115 functions agree, from 16 distinct compiled bodies. 41 of them (12 bodies, table below) are `collect_seq`
  with writer `Vec<u8>` and had no window before. The other 20 (4 bodies, second table) had only an automatic copy entry
  and are now registered from this compiled source. The map forms go through `indexmap::map::serde_seq` and call `(&K, &V)::serialize` out of line:

| bytes | copies | starts | sequence (stand-in types) | bucket stride, key offset |
|---|---|---|---|---|
| 767 | 6 | 0x220c380 0x221d930 0x4130260 0x415d540 0x52cfd70 0x52d33a0 | slice of 8-byte integers (`Vec<u64>`, `Vec<K8>`) | 8 |
| 777 | 9 | 0x2215d60 0x2224fe0 0x2257d50 0x413a840 0x4141930 0x4185850 0x52815d0 0x5287d70 0x52e7650 | `&IndexMap<K8, K8>` | 0x18, +8 |
| 777 | 3 | 0x224d600 0x414adb0 0x52cce80 | `&IndexMap` with 32 bytes of key and value, key first (`K8`/`Addr`, `K8`/`K24` or `K24`/`K8` give this layout) | 0x28, +8 |
| 777 | 3 | 0x2247e30 0x41662e0 0x52d6a00 | `&IndexMap<key of 8 bytes or less, N56>` (56-byte value with a niche) | 0x48, +0x40 |
| 761 | 3 | 0x2234650 0x4158510 0x52de080 | `&IndexMap<Addr, R10>` class (20/24-byte key, 80-byte value) | 0x70, +0x58 |
| 793 | 3 | 0x22191a0 0x416a630 0x5299c50 | `&IndexMap<Addr, N120>` (120-byte value with a niche) | 0x98, +0x80 |
| 809 | 3 | 0x2218e70 0x4190640 0x529fc80 | `&IndexMap<Addr, R16>` class (20/24-byte key, 128-byte value) | 0xa0, +0x88 |
| 778 | 3 | 0x2250c10 0x4191a30 0x52ec2a0 | `&IndexMap<K16, u64>` class (key at 0, hash at 16, value at 24; `Box<str>` keys give the same layout) | 0x20, +0 |
| 844 | 1 | 0x2206130 | slice of 208-byte elements (`Vec<T208>`), element writer out of line | 0xd0 |
| 844 | 1 | 0x22521f0 | slice of 168-byte elements (`Vec<T168>`), element writer out of line | 0xa8 |
| 492 | 3 | 0x2213fe0 0x4174bc0 0x52bd770 | `&VecDeque` of 8-byte elements (`VecDeque<u64>`), loop in an out-of-line `try_fold` | 8 |
| 510 | 3 | 0x21ff1b0 0x4172120 0x52bc710 | `&VecDeque` of 32-byte elements (`VecDeque<R4>`), loop in an out-of-line `try_fold` | 32 |

- Functions that had only an automatic copy entry (`node115-xcopy-*`, `node115-dcopy-*`, which reuse the compiled body
  of another window) are searched as well. 20 agree with this build:

| bytes | copies | starts | compiled function | replaced entries (component kept) |
|---|---|---|---|---|
| 589 | 10 | 0x21fd150 0x2242b80 0x2246990 0x224b440 0x4175910 0x4177e10 0x5280b80 0x52921f0 0x52b7b50 0x52eb140 | owned-writer `collect_seq` over a `&BTreeSet` (stand-in element type), `btree::Iter::next` out of line | xcopy, risk |
| 453 | 6 | 0x228a860 0x2290380 0x41c1df0 0x41c33f0 0x5315a00 0x531a7a0 | serde_core `(T0, T1)::serialize` (pair element of the IndexMap forms) | dcopy, dex-registry |
| 316 | 3 | 0x531f560 0x531fff0 0x5321a20 | rmp-serde `Tuple::serialize_element` | dcopy, foundation |
| 796 | 1 | 0x4ecced0 | `<rmp_serde::encode::Error as Debug>::fmt` | xcopy, node-runtime |

- A second build and a build of the packet copied below another root reproduce 61 of 61 records. The same harness
  built with one codegen unit reproduces 0 of 61.
- `--register` registers 61 windows (40,726 bytes; 38,282 raw-equal, the rest in relocation fields) in
  `research/byte-windows/dep-vendored-crates-06.json`: the 41 earlier windows (30,374 bytes) and 20 that replace the
  automatic copy entries above (10,352 bytes), which it removes from `exact-copies.json` and
  `exact-copies-differing-callees.json`. Those 10,352 bytes were already counted through the copy entries, so they
  add no new coverage; only their source changes to a compiled body. `overlaps.py` prints nothing.
- The 589-byte form was out of reach in earlier exploratory builds, which all set the codegen-unit count through
  `CARGO_PROFILE_RELEASE_CODEGEN_UNITS`; that changes cargo metadata hashes and with them the codegen-unit merge.
  This harness leaves the count at its default.

## Inference

Node 115 serializes these values with an rmp-serde serializer that owns its `Vec<u8>` buffer and has the default
configuration. In exploratory builds (not in the log) the IndexMap forms with `with_struct_map()` loaded the config bytes
before the buffer allocation: the forms with the layouts of 0x2218e70 (809) and 0x22191a0 (793) came out at 825 and
809 bytes. With the plain serializer they agree. The 767-byte form is the
owned-writer twin of 0x2218260 (`RE-002-i3929-rmp-seq-layouts`), and the 777-byte form is the owned-writer twin of the
998/1,293-byte forms in `RE-002-i3929-indexmap-serde-seq`. The 510-byte `VecDeque` form at 0x52bc710 is the caller of
the 32-byte fold 0x4ff2340 described in `RE-001-node115-deque-rmp-folds`; the folds are not credited here.

## Limits

- Element and key/value types are layout stand-ins chosen from the bucket stride and key offset that each target
  function uses (the table above). Several stand-ins give the same layout, so the classes are not type identifications. The packet does not say which node type a
  window serializes.
- Only 27 of the 242 direct calls reach a node 115 callee of the compiled callee's size. Callee identity is checked by
  relocation-target consistency within each window, not by callee bytes: the element writers and `write_uint` in
  node 115 are other instances or were compiled to other sizes.
- Equal code at several addresses is not proof of separate source instances.
- Only code of published crates is credited, under `dependency` vendored-crates (rmp-serde); not first-party credit.

## Reproduce

    python3 research/work-items/RE-002-i3929-rmp-owned-writer/verify.py            (replay, no compiler)
    python3 research/work-items/RE-002-i3929-rmp-owned-writer/verify.py --build DIR (rebuild and compare, rustc 1.95.0)
    python3 tests/test_i3929_rmp_owned_writer_115.py
