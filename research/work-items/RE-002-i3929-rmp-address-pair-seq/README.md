# RE-002 i3929: rmp-serde collect_seq over an IndexMap of (address, u64) pairs, element writer inlined

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).
Static analysis only. The captured node was not executed.

## Question

The 998-byte shape at 0x2248140 (copy 0x4138360) is `<&mut rmp_serde::Serializer<&mut Vec<u8>, C>>::collect_seq`
over an IndexMap entries vector with 40-byte buckets: value at +8 (8 bytes, written by `Tuple::serialize_element`
0x2293fe0, which loads a `u64` through the pointer it gets and calls `write_uint`), key at +16 (written by
0x2297f40, the registered address element writer). Hash 8 + value 8 + a 20-byte key with alignment 1 gives that
bucket. Earlier IndexMap harnesses give a body that differs only in passing the value by value (argument promotion of
the `u64` element writer). In node 115, 0x2293fe0 has a second caller, the `try_for_each` closure 0x227d5c0, which
in turn is called by an L1Map form (0x220ad20) and an IndexMap form (0x2256480); a shared element writer cannot be
promoted.

## Observations (`offline.log`)

- `harness/s10` (alloy-primitives 1.7.3 vendored, const-hex 1.14.0, as in `RE-002-i3929-rmp-b256-seq`) holds a struct
  with `IxSeq<Address, u64>` (through `indexmap::map::serde_seq`), `IxMap<Address, u64>` (`collect_seq(map.iter())`) and
  `L1Map<Address, u64>`, plus seven other IxSeq key/value pairs, all written with `rmp_serde::to_vec_named`.
- `verify.py --build` compares every compiled function of a published crate (rmp-serde, serde_core) with each node 115
  function that has no window yet, or only an automatic copy entry: whole FDE extent equal outside relocations, at
  least 128 fixed bytes, every relocation consistent with the compiled symbol.
- 3 node 115 functions agree, from 2 compiled bodies:

| bytes | copies | starts | compiled function |
|---|---|---|---|
| 998 | 2 | 0x2248140 0x4138360 | `collect_seq` over `&IndexMap<Address, u64>` class, `&mut Vec<u8>` writer |
| 536 | 1 | 0x41c02e0 | serde_core `(T0, T1)::serialize` (replaces the automatic copy entry `node115-dcopy-41c02e0`, component dex-registry kept) |

- A second build and a build of the packet copied below another root reproduce 3 of 3 records. The same harness
  built with one codegen unit reproduces 0 of 3.
- `--register` registers 3 windows (2,532 bytes; 2,372 raw-equal, the rest in relocation fields) in
  `research/byte-windows/dep-vendored-crates-06.json`: 2 new (1,996 bytes) and 1 that replaces a copy entry
  (536 bytes, already counted; the copy entry is archived as `prior_candidate`). `overlaps.py` prints nothing.

## Build notes (exploratory, not part of the log)

- `IxSeq<Address, u64>` alone, or with `Vec<(u64, u64)>` and `Vec<(Address, u64)>` users, gives a 998-byte body that
  passes the value by value. With `L1Map<Address, u64>` and without `IxMap`, the IndexMap form becomes the 486-byte
  out-of-line form instead (see `RE-002-i3929-rmp-pair-element`).

## Limits

- `Address` and `u64` are a layout class for the key and value (20-byte key with alignment 1, 8-byte value written as an
  unsigned integer); which node map this is, is not established.
- Only code of published crates is credited, under `dependency` vendored-crates.

## Reproduce

    python3 research/work-items/RE-002-i3929-rmp-address-pair-seq/verify.py             # replay, no compiler
    python3 research/work-items/RE-002-i3929-rmp-address-pair-seq/verify.py --build DIR # rebuild and compare
    python3 tests/test_i3929_rmp_address_pair_seq_115.py
