# RE-007 #3916 · MarginTable rejects a u8 (0x4d72080)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `risk` (#3916). The part list label ("orderbook struct serialize CoinSzi") was a guess
  from a neighbouring function. The `expecting` text this body points to is `struct MarginTableSerde`.
- Claim: the complete .eh_frame FDE `0x4d72080..0x4d72119` (153 B) compares relocation-qualified with
  `<MarginTable as Deserialize>::deserialize::<serde_core::de::value::U8Deserializer<rmp_serde::decode::Error>>`.
  It is built with Rust 1.95.0 from the existing clean-room `MarginTable` / `MarginTableSerde` model in
  [src/node115-risk-margin-table-serde](../../../src/node115-risk-margin-table-serde/src/lib.rs).
  134/153 bytes are raw equal, and 133/133 are equal outside the five relocation fields.
  All five destinations are checked in the target. One new window, no raw-equal window, no mismatch.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-007-i3916-margin-table-u8-reject
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/mtu cargo +1.95.0 test --release --offline --locked --manifest-path "$d/Cargo.toml"
python3 tests/test_margin_table_u8_reject_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the packet crate twice from empty Cargo homes. The build uses opt-level 3, overflow checks,
ThinLTO, two codegen units, v0 symbols and saved objects. It extracts the one function, requires the two builds
to be identical, compares it with the target and rejects eight corruptions. `--write` refreshes `body.bin` and
`records.json`. [offline.log](offline.log) is the raw output, with the workspace prefix removed.

## What the body does

`MarginTable` is `#[serde(from = "MarginTableSerde")]`. Given a `U8Deserializer`, the derived visitor of
`MarginTableSerde` receives `visit_u8`, and the serde default turns that into
`invalid_type(Unexpected::Unsigned(v), &visitor)`. That builds `fmt::Arguments` from the pieces
"invalid type: {}, expected {}" and calls `<rmp_serde::decode::Error as de::Error>::custom`.
The error is produced in a stack temporary and then moved into `Result<MarginTable, _>`. The niche
`0x8000000000000000` in the first word marks `Err`. That move is the `from` conversion. A build that returns
`MarginTableSerde` directly writes the error in place (131 B), so it does not match.

rmp_serde 1.3.0 reaches this when a MessagePack `bin` value is read where a tuple is expected
(`any_inner(visitor, false)` visits the bytes as a sequence of u8). The only caller is the `E8` call at
`0x47f5f58` in FDE `0x47f5e60..0x47f5fe0`. That is the `visit_seq` of a two-element tuple visitor (its
`expecting` text is `a tuple of size 2`), and it calls this function for the second element.

| Object offset | Built symbol | node #115 destination |
| ---: | --- | --- |
| 43 | compiler data (32 B): `&dyn Expected` vtable of the visitor | 0x649ae18: words 0, 0, 1, then RELATIVE to FDE 0x4d9c390, which writes the 23 bytes `struct MarginTableSerde` |
| 65 | `<serde_core::de::Unexpected as Display>::fmt` | GOT 0x64dfed0, RELATIVE to FDE 0x5c4f380 |
| 87 | `<&dyn serde_core::de::Expected as Display>::fmt` | FDE 0x57a6f70 |
| 99 | compiler data (30 B): format pieces | 0x44f07a; all 30 bytes equal the built data |
| 109 | `<rmp_serde::decode::Error as de::Error>::custom::<fmt::Arguments>` | FDE 0x4892290 |

## Inferences and limits

- Two codegen units were chosen by comparison. With 4, 8 or 16 units the function stays exported and ends with
  `mov rax, rbx` (156 B). With one unit it compiles to a different 137-byte body. The node build partition is
  not known. The setting only reproduces a function that LLVM treats as internal.
- The first tuple element (`MarginTableId` here) is a stand-in. Only the `MarginTable` element is compared.
- Where the `(id, MarginTable)` rows are stored, and which state type owns them, is not established here.
