# BookFlags serializers, second copies (0x3699a90, 0x3699620 partial), and three field writers (#11389)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only.

## Result

| Window | Bytes | Relocation-field bytes | Differing outside them | Constants equal | Registry |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x3699a90..0x369a18d` BookFlags `Serialize`, rmp-serde | 1,789 | 192 | 0 | 13 of 13 | new |
| `0x3699620..0x3699a8e` BookFlags `Serialize`, serde_json pretty | 1,134 | 180 | 1 | 18 of 18 | new, partial |
| `0x37bc440..0x37bc4d1` field writer, key `pmv` | 145 | 12 | 0 | 1 of 1 | replaces `node115-dcopy-37bc440` |
| `0x37bc690..0x37bc721` field writer, key `pma` | 145 | 12 | 0 | 1 of 1 | replaces `node115-dcopy-37bc690` |
| `0x37bca00..0x37bca91` field writer, key `mbs` | 145 | 12 | 0 | 1 of 1 | replaces `node115-dcopy-37bca00` |

All five compiled functions have the length of the target FDE and are equal to it outside the relocation fields (one byte
differs in `0x3699620`, see below),
which are left unplaced (zero in `bodies.bin`); no value is taken from the target. Every relocation that points
to read-only bytes in the build (the field-name keys) points to the same bytes in #115 (`constants` in
`comparison.json`). Callee relocations are recorded by symbol name and not checked against #115 destinations.
New windows: 1,789 bytes equal and 1,134 bytes partial. The three writers were registered before as differing-callee copies of another compiled
body; they are now compiled from this source and keep the old entry as `prior_candidate`.

## Observations

- `0x3699a90` writes the 22-field record that
  [RE-010-node115-exchange-state-serializers](../RE-010-node115-exchange-state-serializers/README.md) calls
  `BookFlags` (keys `dp du o os pmmt pmmu e pmv pma r p n b bog pmdl pml uobc ubgl ubul bwo mbs u`). It is the
  rmp-serde 1.3.0 `Serializer<&mut FallibleWriter>` instance, like that packet's `0x27610b0` (1,835 B). The writer
  type follows from the code: the bytes are pushed through a pointer to a `Vec` loaded from the serializer, and
  `write_str` at `0x41c6110` has the length of this harness's `write_str::<FallibleWriter>` (1,270 B).
- The two copies differ only in field writers whose key was folded in: in `0x3699a90` the writers for
  `pmmu` (`0x37bb7c0`), `pmv`, `pma` and `mbs` get only the value, and the `f64` writer for `p` and `n`
  (`0x37bc3e0`) gets the key pointer but not its length. That happens when a writer instance has one caller
  (or callers that agree on the argument). The packet harness is the RE-010 harness with two lines removed
  (`none::<OrderLimits>()` and `none::<Others>()` in `exercise_all`), so that no other record uses those
  writers. The rest of the harness is byte-identical (`offline.log`).
- `0x3699620` is the serde_json `Serializer<&mut Vec<u8>, PrettyFormatter>` instance of the same record (it
  raises the indent at `+0x18` and clears `has_value` at `+0x20`). Here the writers for `bog` and `uobc`
  take the key as an argument, so the node has other JSON users of those two field types. The harness adds
  them as `Others2` and serializes `Others` and `Others2` through this JSON serializer only (`run_json`);
  the rmp-serde results above do not change.
- In `0x3699620` one byte differs, at offset 462 (`0x36997ed`): #115 has `mov rsi,[rbx+0x128]`
  (`48 8b b3 28 01 00 00`), the build `lea rsi,[rbx+0x128]` (`48 8d ...`). The callee is the `pma` (`i64`) JSON
  writer: in #115 (`0x37ba570`, 193 B) it takes the value, has the entry inlined and calls the shared
  `write_i64` at `0x41d5380` (15 callers); in this build it is a 55-byte wrapper that takes a pointer. No source
  form for that was found (an `i64` newtype JSON user changed nothing), so the window is partial.
- `0x37bc440`, `0x37bc690` and `0x37bca00` have identical code; the key length immediate (3) and the key
  constant tell them from the `pmmu` writer. The `pma` writer is an `i64` field and calls `write_sint`.

## Inference and limits

- The Rust names (`BookFlags`, `Volume`, `Size`, field types) are the RE-010 packet's; the keys come from #115.
  `Opaque` fields stand for types this function passes on by address.
- The harness change is a build device that reproduces the single-caller writers. It does not show which crate
  of the node holds this copy; the owner table lists its only caller under `abci`. The windows follow the
  RE-010 packet and are put under `exchange`; the three writers are rmp-serde generics and carry
  `dependency: vendored-crates`.
- Not reproduced: `0x37ba570` (above) and the `f64` writer `0x37bc3e0` (95 B). In this build `serialize_f64` is inlined into it
  (125 B); #115 tail-jumps to the separate `serialize_f64` at `0x4199450`. `0x37bb7c0` (`pmmu`) and
  `0x37bc8e0` (`e`/`bwo`) are equal here too but were already registered from source and are left alone.

## Files

`harness/` (cargo workspace), `plan.json` (target windows, symbol parts, replaced ids), `compare.py`
(`--build DIR --write` extracts and compares, no argument verifies, `--register` writes the shard),
`comparison.json`, `bodies.bin`, `offline.log`, `MANIFEST.sha256`; test
`tests/test_bookflags_abci_copy_115.py`.
