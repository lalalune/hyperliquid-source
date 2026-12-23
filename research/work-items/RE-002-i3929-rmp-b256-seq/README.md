# RE-002 i3929: rmp-serde collect_seq over slices of alloy-primitives B256, two writers

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).
Static analysis only. The captured node was not executed.

## Question

Two 1,095-byte shapes of `<&mut rmp_serde::Serializer<W, C>>::collect_seq` (3 copies each) walk 32-byte elements of a
slice (pointer +8, length +0x10), test the serializer human-readable flag, write `0x` (0x7830) and inline the scalar
fallback of `const_hex` (CPU feature test, then a nibble table loop) besides calls to `const_hex::encode_ssse3`
(0x2a31790), `FixedBytes<32>::serialize` (0x298c640) and the fixed 32-byte writer (0x298bad0). That is the
`Serialize` impl of `alloy_primitives::FixedBytes<32>` (`B256`) inlined into `collect_seq(&Vec<B256>)`.
One shape reads the config bytes at +0xc and calls `write_array_len` 0x25e7940 (writer `&mut Vec<u8>`, as built by
`rmp_serde::to_vec_named`); the other reads them at +0x18..+0x1c and calls `write_array_len` 0x25e7c10, which the
owned-writer forms of `RE-002-i3929-rmp-owned-writer` also call (writer `Vec<u8>` held by value).

## Observations (`offline.log`)

- `harness/s9` depends on alloy-primitives 1.7.3 (the vendored copy in `src/node115-db/vendor`, through
  `[patch.crates-io]`, with ruint 1.21.1 from the same directory) and pins const-hex 1.14.0. It serializes structs
  holding `Vec<B256>`, `Vec<Address>`, `BTreeSet<B256>` and `Vec<(B256, B256)>` with `rmp_serde::to_vec_named`, and a
  `Vec<B256>` struct with a plain owned `Serializer::new(Vec::new())`; three `#[serde(flatten)]` users go through both.
- `verify.py --build` compares every compiled function of a published crate (rmp-serde, serde_core) with each node 115
  function that has no window yet, or only an automatic copy entry: whole FDE extent equal outside relocations, at
  least 128 fixed bytes, every relocation consistent with the compiled symbol.
- 6 node 115 functions agree, from 2 compiled bodies:

| bytes | copies | starts | writer |
|---|---|---|---|
| 1095 | 3 | 0x21fde40 0x41888a0 0x52b48e0 | `&mut Vec<u8>` (`to_vec_named`) |
| 1095 | 3 | 0x2225910 0x4169c30 0x52c27c0 | `Vec<u8>` held by value |

- A second build and a build of the packet copied below another root reproduce 6 of 6 records. The same harness
  built with one codegen unit reproduces 0 of 6. (The build below another root reports 8 agreeing functions; only
  the 6 stored records are claimed.)
- `--register` adds 6 windows (6,570 bytes; 6,185 raw-equal, the rest in relocation fields) to
  `research/byte-windows/dep-vendored-crates-06.json`. None was registered before; `overlaps.py` prints nothing.

## Build notes (exploratory, not part of the log)

- With const-hex 1.20.0 (the other vendored copy) the hex scalar loop is not inlined and no 1,095-byte body appears.
- Without the flatten users serialized through the owned writer, the owned form comes out at 1,111 bytes with the
  config loads placed before the buffer allocation (the effect described in `RE-002-i3929-rmp-owned-writer`).

## Limits

- The B256 element type follows from the inlined code (32-byte stride, `0x` prefix, const-hex, FixedBytes<32>
  callees); which node field holds these vectors is not established.
- The const-hex pin (1.14.0) is a build choice; `RE-002-i11387-const-hex-release-ambiguity` shows 1.14.0 and 1.14.1
  are not distinguished by node 115.
- Only code of published crates is credited, under `dependency` vendored-crates (`rmp-serde`), component foundation.

## Reproduce

    python3 research/work-items/RE-002-i3929-rmp-b256-seq/verify.py             # replay, no compiler
    python3 research/work-items/RE-002-i3929-rmp-b256-seq/verify.py --build DIR # rebuild and compare
    python3 tests/test_i3929_rmp_b256_seq_115.py
