# RE-002 i3912: alloy-primitives `FixedBytes<N>` serde_json `StrRead` deserialize (N = 256, 20, 8)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **three bodies compared, one window newly registered** (`0x3d41ee0`, 1,650 B). Every byte outside the recorded
relocation fields is equal in all three; each relocation field resolves to one #115 destination per harness symbol.
Upstream code: alloy-primitives 1.7.3 `bits/serde.rs` `<FixedBytes<N> as Deserialize>::deserialize`
(`deserialize_any` with the hex-string and byte-array `FixedVisitor<N>`) instantiated for
`&mut serde_json::Deserializer<serde_json::read::StrRead>` (serde_json 1.0.152 with `raw_value`). Tagged
`dependency: vendored-crates`, component `foundation` (as the `FixedBytes<32>` reader 0x3d411c0 and the p16 `visit_seq`
windows). Not first-party credit.

| #115 FDE | N | bytes | raw equal | equal outside relocation fields | direct calls in .text | registry |
| --- | --- | --- | --- | --- | --- | --- |
| `0x3d41860..0x3d41eda` | 256 | 1,658 | 1,496 | 1,494/1,494 (41 fields) | 2 | already registered (`node115-fixed-bytes-readers-3d41860`) |
| `0x3d41ee0..0x3d42552` | 20 (`Address`) | 1,650 | 1,494 | 1,494/1,494 (39 fields) | 27 | **new**: `node115-i3912-fixedbytes20-strread-3d41ee0` |
| `0x3d42560..0x3d42bd3` | 8 | 1,651 | 1,495 | 1,495/1,495 (39 fields) | 2 | already registered (`node115-fixed-bytes-readers-3d42560`) |

The 256 and 8 instances were registered on main by another session (`research/byte-windows/fixed-bytes-readers.json`,
an independent harness) while this packet was built; they stay here as comparison evidence only and add no credit.
Only `0x3d41ee0` is in this packet's shard `research/byte-windows/vendored-crates-i3912-fixedbytes-strread.json`.

## Observations (offline.log)

- The callers are EVM JSON readers (`Header` 0x4056950, mempool rows 0x3f52b80 and about a dozen other StrRead struct
  readers for 0x3d41ee0). The reader is `StrRead`: the depth counter is read at `[r14+0x48]` (StrRead with `raw_value`
  is 48 bytes, SliceRead 32), while the SliceRead instances of the same harness read `[r14+0x38]`.
- The relocation fields resolve to the serde_json StrRead helpers (`peek_error` 0x3ef1a90, `parse_integer` 0x3ef2440,
  `end_seq` 0x3ef3560, `end_map` 0x3ef34a0), the `visit_seq` bodies matched by RE-002-node115-vendored-p16-fixedbytes-seq
  (`FixedVisitor<8>` 0x3d44760, `<256>` 0x3d45670, `<20>` 0x3d466a0), `parse_str` and `invalid_type` through the GOT,
  jemalloc `sdallocx`, the overflow panics and `_Unwind_Resume`.

## Build device (harness/)

The harness is the RE-002-node115-vendored-p16-fixedbytes-seq harness (same crates, lockfile, vendored `[patch]` trees and
jemalloc shim) with one added module `c2` holding an `inline(never)` `serde_json::from_str` reader per N, and
`codegen-units = 2` (p16 uses 5). The sweep in offline.log shows that only 2 units give all four StrRead instances at the
#115 lengths (1,658 / 1,650 / 1,692 / 1,651); 3, 4 and 6 to 16 units give other lengths and 1 unit inlines them. This is a
setting that makes rustc and LLVM reach the #115 inlining, not a claim about #115's own unit layout.

## Inference and limits

- Inference: #115 reads 20-, 8- and 256-byte alloy values from JSON strings in its EVM block and transaction readers;
  this packet does not establish which struct fields.
- The `FixedBytes<32>` instance (0x3d411c0, 1,692 B, registered by RE-001-node115-foundation-block-hash-reader) is used
  only as the negative control (a body compared with that neighbour is rejected).
- The harness bodies keep their own linked displacements; equality is claimed outside the relocation fields only.

## How to reproduce

`python3 research/work-items/RE-002-i3912-fixedbytes-strread-deserialize/verify.py` builds `harness/` twice from clean
(`cargo +1.95.0 build --release --offline --locked`, `CARGO_INCREMENTAL=0`,
`RUSTFLAGS="-Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs"`), requires identical builds, runs seven tamper
controls, compares the v0-named instances with the #115 bodies and resolves each relocation field in #115.
`tests/test_i3912_fixedbytes_strread_deserialize.py` rechecks the committed bodies without building. MIT licensed.
