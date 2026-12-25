# RE-001 i3912: `EvmBytes` newtype visitor over serde `ContentDeserializer` (0x3b54430, 0x3b54b10)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **two windows newly registered, relocation-qualified match** (every byte outside the recorded relocation fields
is equal; each harness symbol resolves to one #115 destination). Component `action-wire`.

| #115 FDE | E | bytes | raw equal | equal outside relocation fields | direct calls in .text |
| --- | --- | --- | --- | --- | --- |
| `0x3b54430..0x3b54b10` | `rmp_serde::decode::Error` | 1,760 | 1,587 | 1,560/1,560 (50 fields) | 8 |
| `0x3b54b10..0x3b550b4` | `serde_json::Error` | 1,444 | 1,295 | 1,284/1,284 (40 fields) | 8 |

Source: `<EvmBytes as Deserialize>::deserialize::__Visitor::visit_newtype_struct::<ContentDeserializer<E>>`, i.e. a
serde-derived newtype `EvmBytes(HexData)` read from buffered content (an internally tagged or untagged action enum).
The inner `HexData::deserialize` is inlined: `deserialize_any` over the 22 `Content` variants, with the default
`visit_u8/u16/u32/f32/char` forwarders and the `DataVisitor` (`visit_str` by `const_hex::decode`, `visit_seq`,
`visit_bytes`, `visit_byte_buf`).

## Harness

`harness/` is a copy of the RE-002-node115-deps-wave-requests probe (same sources, lockfile, jemalloc shim, vendored
`[patch]` trees; paths adjusted one directory deeper) with the `shared` feature on by default and `codegen-units = 4`.
That packet's own builds (u2..u32, u8s, u16s) give this visitor at other lengths for the `8s` build (1,737 B); a sweep of
the `shared` build at 2, 4, 5, 6, 12, 16, 24 and 32 units (offline.log) gives 1,760 B at every count but 2.

## Inference and limits

- `HexData` is the probe's layout stand-in for a byte string read like `alloy_primitives::Bytes` (same visitor source as
  alloy-primitives 1.7.3 `bytes/serde.rs`); the #115 type name is not established. `EvmBytes` is the probe name of the
  newtype used by `SendToEvmWithDataAction`-style payloads (RE-001-i3912-evm-data-clone). Owner by caller: the action
  content decoders (0x39f0f10, matched by RE-002-node115-deps-wave-requests) and the content `next_element` 0x3b66e00.
- The harness bodies keep their own linked displacements; equality is claimed outside the relocation fields only.

## How to reproduce

`python3 research/work-items/RE-001-i3912-evm-bytes-content-reader/verify.py` builds `harness/` twice from clean
(`cargo +1.95.0 build --release --offline --locked`, `CARGO_INCREMENTAL=0`,
`RUSTFLAGS="-Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs"`), requires identical builds, runs seven tamper
controls and resolves each relocation field in #115. `tests/test_i3912_evm_bytes_content_reader.py` rechecks the committed
bodies without building. MIT licensed.
