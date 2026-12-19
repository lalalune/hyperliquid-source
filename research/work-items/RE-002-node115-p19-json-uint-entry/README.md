# RE-002 · serde_json serialize_entry with a one-word ruint value holder

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

- 0x506b3e0, 0x5076580 and 0x507add0 are complete 384-byte .eh_frame FDEs with the same bytes apart from rel32 fields.
  Each is serde default `SerializeMap::serialize_entry` over a serde_json `Compound` (writer `&mut Vec<u8>`, compact
  formatter): `unreachable!()` for the `RawValue` variant (panic location serde_json ser.rs:641, the
  `serialize_key` arm in 1.0.154), the `,` / `"` / key / `"` / `:` writes with `format_escaped_str_contents`
  (0x50a3510) out of line, and four `RawVecInner::reserve::do_reserve_and_handle` (0x5963a10) slow paths.
- The value write is a tail jump with `rdi = *value` (the value is one word holding a pointer):
  0x506b3e0 -> 0x4f00310, 0x5076580 -> 0x4f00650, 0x507add0 -> 0x4effcf0. RE-001 owners assign all three callees to
  `crate:ruint` (library location ruint serde.rs:48, the `write_hex` unwrap in ruint 1.17-1.21). 0x4f00310 formats a
  one-limb value, 0x4f00650 a two-limb value (16-byte copy), 0x4effcf0 first tests a dword tag (`Option`).
- Node #115 loads `*value` only after the `:` write. A plain `&U64` or `Box<U64>` value lets LLVM hoist that load (390
  bytes, mnemonic ratio 0.863). The load stays in place only when the value is not `Freeze`, so rustc gives the
  pointer no `noalias`.
- Callers (node115.sqlite reference table): 0x506b3e0 from 0x5b61290 (15 sites), 0x5abb420 (3), 0x5b64ad0 and four
  registered 55-byte `SerializeStruct::serialize_field` wrappers; 0x5076580 and 0x507add0 from 0x5b61290 and four
  wrappers each. 0x5b64ad0 passes a stack slot holding a field address as the value.

## Reconstruction

[harness/](harness/) builds serde_json 1.0.154 (`raw_value`), serde 1.0.229 and ruint 1.21.1 with Rust 1.95.0,
ThinLTO, `overflow-checks`, tikv-jemallocator 0.6.0 and default codegen units. The value type is a **layout stand-in**:
`Uc<T>(UnsafeCell<&T>)` for `T` = `Uint<64,1>`, `Uint<128,2>` and `Option<Uint<64,1>>`, used as the fields of nine
derived structs so that `serialize_entry` has many callers and stays out of line. A `collect_str` user keeps
`format_escaped_str_contents` out of line, and `Vec::reserve` calls with other element sizes keep
`do_reserve_and_handle` unspecialised, as in node 115. These are build devices, not claims about node source.

Negative results from the same session (builds not committed, see Scope): with `&U64` / `Box<U64>` values the body is
390 bytes (load hoisted); with per-field `serialize_with` wrappers `serialize_entry` is inlined into each struct;
without the extra `reserve` callers `do_reserve_and_handle` loses its align/size arguments (342 bytes).

## Result

Counts from `census.py --verify` (see `offline.log`): 3 windows, 1,152 bytes, 1,059 raw-equal bytes, 108 bytes of relocation fields, 1 distinct compiled bodies, and no other differing byte. Callee roles against registered labels: 15 same.

## Scope and unknowns

- Matched: the instruction bytes of these three functions. The `U64` and `U128` instances compile to the same bytes,
  so one distinct body covers all three windows; the rel32 fields (callees, panic data, GOT slot) are relocations whose
  node 115 destinations records.json keeps.
- 0x507add0: the harness `Option<Uint>` instance inlines the Option serialize into its body (485 bytes), while node 115
  calls 0x4effcf0 out of line. Its window is credited with the shared body, whose only differing field is that callee.
- Not identified: the real value type (some non-`Freeze` one-word holder of a `&Uint`), the structs that own the fields,
  and the owning component. The windows carry the `vendored-crates` dependency tag (serde/serde_json generic code).
- Reproduce: run the commands at the top of offline.log from the repository root.
