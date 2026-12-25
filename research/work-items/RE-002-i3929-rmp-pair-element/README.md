# RE-002 i3929: rmp-serde collect_seq forms whose pair-element writer is shared by an L1Map and an IndexMap

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, 16 codegen units).
Static analysis only. The captured node was not executed.

## Question

Two 486-byte shapes of `<&mut rmp_serde::Serializer<W, C>>::collect_seq` (9 copies) read an IndexMap entries vector
(pointer at +8, length at +0x10, buckets of 24 or 56 bytes) and call `MaybeUnknownLengthCompound::serialize_element`
out of line (0x227d760 for the 24-byte form). Earlier IndexMap harnesses inline that element writer. In node 115,
0x227d760 has exactly two direct callers: 0x225637d (inside the 486-byte form 0x2256290) and 0x22486e9 (inside
0x2248530, an already registered 644-byte collect_seq over the L1Map iterator). So one `(&K, &V)` element writer is
shared by an L1Map and an IndexMap of the same key and value types, which keeps it out of line.
The serializer config bytes sit at +8..+0xc, so the writer is `&mut Vec<u8>` (`rmp_serde::to_vec_named`).

## Observations (`offline.log`)

- `harness/s7` defines, for four key/value pairs (`K8`/`K8`, `K24`/`K24`, `u64`/`u64`, `K16`/`K32`), a struct with an
  `L1Map<K, V>` field and an `IxSeq<K, V>` field (IndexMap written through `indexmap::map::serde_seq`), and a struct
  holding a `Vec` of it, all written with `rmp_serde::to_vec_named`.
- `verify.py --build` compares every compiled function of a published crate (rmp-serde, serde_core) with each node 115
  function that has no window yet: whole FDE extent equal outside relocations, at least 128 fixed bytes, every
  relocation consistent with the compiled symbol.
- 11 node 115 functions agree, from 3 distinct compiled bodies:

| bytes | copies | starts | sequence (stand-in types) |
|---|---|---|---|
| 486 | 6 | 0x2256290 0x2256480 0x412cf10 0x413a310 0x527f580 0x528cb60 | `&IndexMap` with 8-byte key and value (24-byte bucket) |
| 486 | 3 | 0x22130d0 0x417ab80 0x5290de0 | `&IndexMap` with 48 bytes of key and value (56-byte bucket) |
| 660 | 2 | 0x221fac0 0x52d81d0 | L1Map iterator with 48-byte ring elements (`L1Map<K24, K24>` / `L1Map<K16, K32>` class) |

- A second build and a build of the packet copied below another root reproduce 11 of 11 records. The same harness
  built with one codegen unit reproduces 0 of 11.
- `--register` adds 11 windows (5,694 bytes; 5,365 raw-equal, the rest in relocation fields) to
  `research/byte-windows/dep-vendored-crates-06.json`. None was registered before; `overlaps.py` prints nothing.

## Build note

The harness profile states `codegen-units = 16` (the release default). Stating it changes the cargo metadata hashes,
so symbol names and with them the order in which rustc merges codegen units change. In an exploratory build without
that line (not part of the log) the 486-byte forms still agreed but the 660-byte L1Map forms did not.
This is a build device; it does not say how the node crates were configured.

## Limits

- Key and value types are layout stand-ins chosen from bucket stride and ring element size. Several stand-ins give the
  same layout, so the classes are not type identifications, and the packet does not say which node type a window
  serializes.
- Only code of published crates is credited, under `dependency` vendored-crates (`rmp-serde`), component foundation.
- Callee identity is checked by relocation target consistency, not by callee bytes (16 of 46 direct calls reach a
  callee of the same size in the build).

## Reproduce

    python3 research/work-items/RE-002-i3929-rmp-pair-element/verify.py             # replay, no compiler
    python3 research/work-items/RE-002-i3929-rmp-pair-element/verify.py --build DIR # rebuild and compare
    python3 tests/test_i3929_rmp_pair_element_115.py
