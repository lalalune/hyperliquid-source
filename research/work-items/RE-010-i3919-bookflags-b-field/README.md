# BookFlags key `b` field writer at 0x37bb4f0: the `er` field is an IndexMap (#3919)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Task: issue #3919 (exchange), smallest uncompared owned row in
[RE-010-i3919-exchange-owned-inventory](../RE-010-i3919-exchange-owned-inventory/inventory.tsv)
(`owned-caller-evidence`, literal `0x79c5cc`).

## Status: evidence only, no window

The window `0x37bb4f0..0x37bb695` was registered on main by
[RE-009-i3923-abci-book-flags-b-37bb4f0](../RE-009-i3923-abci-book-flags-b-37bb4f0/README.md)
(`node115-fp-i3923-abci-book-flags-b-37bb4f0`, 388/421 B raw-equal, relocations placed) while this packet
was being pushed. That packet's bytes are stronger, so this packet registers nothing.
What it adds is the type of the second field. RE-009 models `er` as `Option<Er72>`, a stand-in with a non-zero
niche at `+0x30`. The binary shows `er: IndexMap<u64, V>`, written by `indexmap::map::serde_seq` and skipped by
`IndexMap::is_empty` (Observations). The stand-in gives the same caller bytes, but it does not explain
`collect_seq` at `0x418d3e0`, and a type that holds a `Vec` would not use that niche.

## Result

| Window | Bytes | Relocation-field bytes | Differing outside them | Constants equal | Registry |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x37bb4f0..0x37bb695` `serialize_field` for BookFlags key `b`, rmp-serde | 421 | 40 | 0 | 3 of 3 | none (registered by RE-009, above) |
| `0x3699a90..0x369a18d` BookFlags `Serialize` (check only) | 1,789 | 192 | 0 | 13 of 13 | unchanged ([RE-010-p15-bookflags-abci-copy](../RE-010-p15-bookflags-abci-copy/README.md)) |

The compiled function has the length of the #115 FDE and is equal to it outside its ten 4-byte relocation fields.
The fields are left unplaced (zero in `bodies.bin`); no value is taken from the target. The three
read-only referents (keys `b` at `0x79c5d6`, `e` at `0x79c5cc`, `er` at `0x79d38b`) are the same bytes in #115.
The caller still matches with the typed field, so the change does not cost the registered caller window.

## Observations

- The only caller is `0x3699def` in `0x3699a90`, the rmp-serde `Serializer<&mut FallibleWriter>` copy of the
  22-field BookFlags record. It passes the record base (`rdx = r13`): key `b` is the field at offset 0, 88 bytes.
- The function tests serializer byte `+0xb` (named mode) and writes key `b` through `write_str` (`0x41c6110`).
  The key is folded in (one caller), like the `pmv`/`pma`/`mbs` writers of the base packet.
- The value is a derived struct of two fields, each skipped when absent:
  - `e`: `Option<f64>` at `+0`/`+8`. The tag is added to the field count, and the value goes by `xmm0` to the
    separate `serialize_f64` at `0x4199450` (486 B).
  - `er`: at `+0x10`, 72 bytes. The skip test reads `[+0x40]`, which is `IndexMap::len()` in indexmap 2.7.1
    (`indices.items`, at `+0x30` in `IndexMapCore`). It is not an `Option` niche: an `Option` of a type holding
    a `Vec` would test the capacity niche against `0x8000000000000000` (seen in an intermediate build). The value
    goes by address to `collect_seq` (`0x418d3e0`). That function reads `entries.ptr` and `entries.len` at
    `+8`/`+0x10` and writes 48-byte buckets as 2-tuples (u64 key at `+0x28`, value at `+0` via `0x3694d30`). This
    is indexmap's `map::serde_seq`.
- The field count goes to `write_map_len` (`0x3d4f6d0`) or `write_array_len` (`0x3d50270`), depending on the mode.

Call destinations, read from the #115 operands, against the build's callee sizes: `write_map_len` 713/713,
`write_array_len` 713/713, `serialize_f64` 486/486, `write_str` 1270 (node) vs 1184 (build), `collect_seq`
1957 vs 1859 (stand-in element type). The callees are not claimed.

## Build

`build.sh OUT` builds `harness/`, which is the base packet's harness with one change. BookFlags field `b` is
`BField` (`lib.rs`, `records.rs`), and `indexmap` 2.7.1 (`std`, `serde`) is added with its repository vendors. The
script copies the repository rmp 0.8.14 into `OUT` and adds `#[inline(always)]` to `write_f64`, the same probe hint as
[RE-009-i3923-one-byte-f64](../RE-009-i3923-one-byte-f64/README.md). The copy is patched in with `--config`,
and the repository vendor is not changed. With the hint, `serialize_f64` stays out of line (486 B, as in #115).
Without it, `serialize_f64` is inlined. Adding `#[inline(never)]` to `serialize_f64` as well gives a GOT call
(`ff 15`, 422 B) instead of the direct call of #115, so that hint is not used. Which source attributes or crate
boundaries made this decision in the node build is unknown.

Two builds with an empty `CARGO_HOME`, `--offline --locked`, give identical `comparison.json` and `bodies.bin`
(`offline.log`). `plain()` removes crate hashes and ThinLTO `.llvm.N` suffixes, which depend on the scratch path.

## Inference and limits

- Rust names (`BField`, `e`/`er` field names are the keys; the value type `Opaque<15, 32>`) are ours. The 32-byte
  map value stands for the record written by `0x3694d30`
  ([RE-002-node115-pc-field-writers](../RE-002-node115-pc-field-writers/README.md)); its identity is not claimed.
- The component follows the caller and the base packet (`exchange`). No source path proves the owning crate.
- Relocation fields are not placed here; RE-009 places them for the registered window.
- Callee identity and unwind identity remain open.

## Files

`harness/`, `build.sh`, `plan.json`, `compare.py` (`--build DIR --write`, no argument verifies; `--register` is not used),
`comparison.json`, `bodies.bin`, `offline.log`, `MANIFEST.sha256`; test `tests/test_bookflags_b_field_115.py`.
