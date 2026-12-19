# RE-002 i3929: rmp-serde sequence serializers with an owned Vec<u8> writer

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).
Static analysis only. The captured node was not executed.

## Question

Two shapes of `<&mut rmp_serde::Serializer<W, C>>::collect_seq` stayed unmatched although the same element layouts
were already reproduced for another writer: 767 bytes (6 copies, 0x220c380 ...) and 777 bytes (9 copies, 0x2215d60 ...).
The closest earlier builds differed only in the offsets of the serializer's config bytes (`[rsi + 0x1c]`,
`[r15 + 0x18]` ... in node 115 against `+0xc`, `+0x8` in the build). That points at a writer of 24 bytes held inside
the serializer: `Serializer<Vec<u8>>` by value, as in `Serializer::new(Vec::new())` ... `into_inner()`, instead of the
`Serializer<&mut Vec<u8>>` that `rmp_serde::to_vec` / `to_vec_named` build. (That near miss was an exploratory build
and is not part of the log.)

## Observations (`offline.log`)

- `harness/` serializes stand-in structs through `Serializer::new(Vec::new())` held by value (crates o0n, o0t with
  `with_struct_map()`, o1n without). `verify.py --build` compares every compiled function of a published crate
  (rmp-serde, serde_core) with each node 115 function that has no window yet: whole FDE extent equal outside
  relocations, at least 128 fixed bytes, every relocation consistent with the compiled symbol.
- 15 node 115 functions agree, from 2 distinct compiled bodies:

| bytes | copies | starts | compiled function |
|---|---|---|---|
| 767 | 6 | 0x220c380 0x221d930 0x4130260 0x415d540 0x52cfd70 0x52d33a0 | `collect_seq` over a slice of 8-byte integers (`Vec<u64>` / `Vec<K8>` stand-ins), writer `Vec<u8>` |
| 777 | 9 | 0x2215d60 0x2224fe0 0x2257d50 0x413a840 0x4141930 0x4185850 0x52815d0 0x5287d70 0x52e7650 | `collect_seq` over `&IndexMap<K8, K8>` via `indexmap::map::serde_seq`, writer `Vec<u8>` |

- A second build and a build of the packet copied below another root reproduce 15 of 15 records. The same harness
  built with one codegen unit reproduces 0 of 15.
- `--register` adds 15 windows (11,595 bytes; 10,921 raw-equal, the rest in relocation fields) to
  `research/byte-windows/dep-vendored-crates-06.json`. None was registered before; `overlaps.py` prints nothing.

## Inference

Node 115 serializes these values with an rmp-serde serializer that owns its `Vec<u8>` buffer. The 767-byte form is the
owned-writer twin of 0x2218260 (`RE-002-i3929-rmp-seq-layouts`), and the 777-byte form is the owned-writer twin of the
998/1,293-byte forms in `RE-002-i3929-indexmap-serde-seq`.

## Limits

- Element and key/value types are layout stand-ins (8-byte integers). The packet does not say which node type a
  window serializes.
- Only 6 of the 96 direct calls reach a node 115 callee of the compiled callee's size. Callee identity is checked by
  relocation-target consistency within each window, not by callee bytes: the element writers and `write_uint` in
  node 115 are other instances or were compiled to other sizes.
- Equal code at several addresses is not proof of separate source instances.
- Only code of published crates is credited, under `dependency` vendored-crates (rmp-serde); not first-party credit.

## Reproduce

    python3 research/work-items/RE-002-i3929-rmp-owned-writer/verify.py            (replay, no compiler)
    python3 research/work-items/RE-002-i3929-rmp-owned-writer/verify.py --build DIR (rebuild and compare, rustc 1.95.0)
    python3 tests/test_i3929_rmp_owned_writer_115.py
