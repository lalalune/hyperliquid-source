# RE-011 TransactionSigned read through U8Deserializer (0x22ebb50)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One 155-byte #115 function, `0x22ebb50..0x22ebbeb` (complete `.eh_frame` FDE), is reproduced by a rustc 1.95.0 build
of `<TransactionSigned as Deserialize>::deserialize::<serde::de::value::U8Deserializer<rmp_serde::decode::Error>>`.
The rebuilt body has the same length. All 135 bytes outside its five relocation fields are equal (`verify.py` prints
`non-relocation 135/135`). Every relocation field was decoded in #115 and reaches the expected place:

| Offset | Kind | #115 destination |
| --- | --- | --- |
| +0x2b | data | `0x642c698`, the `&dyn Expected` vtable of the derived `TransactionSignedWire` visitor (24 non-pointer bytes equal; its `fmt` slot is relocated to `0x22f5be0`, the registered `expecting` that writes "struct TransactionSignedWire") |
| +0x41 | GOT | slot `0x64dfed0` -> `<serde Unexpected as Display>::fmt` at `0x5c4f380` |
| +0x57 | code | `0x2d49fb0`, `<&dyn Expected as Display>::fmt` (registered) |
| +0x63 | data | `0x44f07a`, the 30-byte format template "invalid type: {}, expected {}" (equal) |
| +0x6d | code | `0x18be120`, `<rmp_serde::decode::Error as serde::de::Error>::custom` (registered) |

Owner: evm. The type is the node's transaction envelope with `#[serde(from = "TransactionSignedWire")]`; its only
caller (`0x18181ca`) is in the `(T0, T1)` tuple visitor `visit_seq` at `0x18180d0`, which reads a msgpack bin through
serde's `SeqDeserializer` over the bytes. A `u8` can never be a transaction, so the whole body is the
invalid-type error of the wire visitor's default `visit_u8`, mapped into `Result<TransactionSigned, _>` (Err tag 5).

## Source

`harness/src/main.rs` instantiates `rmp_serde::from_slice::<(Time, TransactionSigned)>`. The type definitions are the
independently written ones of [RE-008-alt-state-type-decoders](../RE-008-alt-state-type-decoders/README.md)
(`harness/evm/l`), used as a path dependency without change. `harness/Cargo.toml` pins codegen-units = 2 and the same
vendored crate versions.

## Observations, inferences, unknowns

- Observed: equal length, equal bytes outside relocations, decoded destinations (`offline.log`).
- Observed (negative results, `offline.log`): the same source built at 1, 3, 4 and 16 units gives a 110- or 112-byte
  function that calls the wire decoder out of line, and at 5 units no separate function remains. Only 2 units give the
  node's shape (wire `visit_u8` inlined, temporary copy of the error, no return of the sret pointer).
- Inferred: #115's crate split places the wire visitor in the same unit as this function. The unit count is a build
  device for this window, not a claim about the node's profile.
- Unknown: the first tuple element type. `Time` stands in; the window does not depend on it.

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-evm-transaction-signed-u8/verify.py           # recorded comparison
python3 -B research/work-items/RE-011-node115-evm-transaction-signed-u8/verify.py --build   # rebuild and compare
```

`verify.py` is the comparison script of RE-008-node115-vote-quorum-variants. `bodies.bin` holds the rebuilt body with
every relocation field zeroed; no #115 bytes are copied into it.
