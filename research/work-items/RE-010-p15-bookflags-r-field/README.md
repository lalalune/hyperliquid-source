# BookFlags field r writer 0x37bbf20 (issue #11389)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only.

## Result

| Window | Bytes | Relocation-field bytes | Differing outside them | Constants equal | Registry |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x37bbf20..0x37bc296` `serialize_field` for BookFlags key `r`, rmp-serde | 886 | 64 | 0 | 4 of 4 | new |

The compiled function has the length of the target FDE and is equal to it outside the relocation fields, which are
left unplaced (zero in `bodies.bin`); no value is taken from the target. The four relocations to read-only bytes
(the keys `r`, `u`, `p`, `t`) point to the same bytes in the target (`constants` in `comparison.json`). Callee
relocations are recorded by symbol name and not checked against target destinations. Two clean builds give the
same result (`offline.log`).

## Observations

- The only caller of `0x37bbf20` is the abci copy of the 22-field BookFlags rmp writer `0x3699a90`
  (call at `0x3699d84`), registered from
  [RE-010-p15-bookflags-abci-copy](../RE-010-p15-bookflags-abci-copy/README.md). There the field `r` was an
  `Opaque<9, 48>` stand-in. This packet is that harness with `r` replaced by a real type, read from the code:
  - key `r` is written inside the function (single caller, key folded in, like the `pmv`/`pma`/`mbs` writers);
  - the value is a 48-byte struct written as a map or array of 3 fields, or 2 when the byte at `+0x28` is zero:
    `u` (that byte; written as `true` through the out-of-line `Marker::to_u8` at `0x3d52310`), `p`
    (`+0x20`, passed to `write_uint` at `0x3d517e0`) and `t` (`+0x00`, 32 bytes: a `BTreeMap` or a
    `VecDeque` of 184-byte rows, told apart by the capacity niche, passed to `collect_seq` at `0x4163830`).
  - `0x4163830` is registered (RE-002-i3929-l1map-rmp-sequences, model `ring_d`) as the `collect_seq` of a
    RingMap with `u64` keys and a 176-byte value whose serializer is out of line, so `t` is
    `RingMap<u64, Opaque<13, 176>>` with the RingMap source of
    [RE-001-p15-reference-oracle-writers](../RE-001-p15-reference-oracle-writers/README.md) (unchanged copy).
- Source forms that matter (negative results in `offline.log`): with `skip_serializing_if` on a plain
  `!*b` predicate (in the same crate or another) the writer is 797 B, because the field count is computed from
  `u` directly and `Marker::to_u8(True)` is folded. A generic `is_default<T: Default + PartialEq>` predicate
  in its own crate (`harness/u`) gives the target's `sete`/`xor 3` count and keeps the `to_u8` call
  (893 B). Making `p` a `u64` newtype moves its load after the key write, as in the target (886 B, equal).
- The parent windows of RE-010-p15-bookflags-abci-copy compile the same in this harness (`0x3699a90` 0
  differing bytes, the JSON copy `0x3699620` its known single byte, the three 145 B writers 0).

## Inference and limits

- The names `RField`, `Pn`, `skip_helpers::is_default` and the `Opaque` value are stand-ins; the keys and
  the layout come from the target. The 176-byte row value is not identified: only its address is passed on.
- The window is a rmp-serde 1.3.0 generic instance for an exchange record type; it is put under `exchange`
  with `dependency: vendored-crates`, as the earlier field writers of this record.

## Reproduce

    (cd harness && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$TMPDIR/rfa RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked)
    python3 -B compare.py --build $TMPDIR/rfa
    python3 -B compare.py
    python3 tools/run_tests.py --only tests/test_p15_bookflags_r_field_115.py
