# L1Map readers for further row types (#115)

Rebuilds the two visitor methods that read an `L1Map<K, V>` (`visit_map` and `visit_seq`) for row types that had no
compared code yet, over JSON text, JSON slices, MessagePack and serde buffered content. The map source is the known
`base/src/l1_map` shape: collect rows, sort by key, reject a repeated key with "duplicate key", keep up to 64 rows in a
ring and more in a tree.

## Result

| Owner | Windows | Bytes |
|---|---:|---:|
| foundation, map readers (`Rows::visit_map`, `Rows::visit_seq`) | 88 | 62,901 |
| `rust-alloc` dependency | 24 | 10,830 |
| `rust-core` dependency (drop glue) | 64 | 12,554 |
| Total | 176 | 86,285 |

Every window is one complete #115 unwind range, equal to a post-ThinLTO function of this harness outside the relocated
fields. 80,030 of the 86,285 bytes are equal before any field is masked. `census.py` also checks what each relocated
field points at: function starts, jump tables, and constants by content.

## What is and is not shown

- Two builds. The default build reads every row type through all readers and also drops values on their own. The
  `second` feature (`combos2.rs`) builds rows whose values are only ever dropped as part of a row (`R<T, 1>`, `M = 1` in
  `lib.rs`). In #115 most map values are never dropped alone: their destructor is then folded into the row destructor,
  and the reader calls the row destructor instead of the value destructor. 15 of the 88 registered readers are taken from this build.
- The key decoders are the real hex decoders. The key type changes register allocation, so `H160` and the wrapped
  `Address` select different copies of otherwise equal readers.
- The value types are layout stand-ins. A reader depends on the size, alignment, spare tag values and destructor of its
  value, and on whether the value is read as a named struct. Those are fixed by the match. Field names, field meaning and
  the real type names are not shown, and the value decoders themselves are opaque in this harness.
- `bodies.bin` keeps the bodies of its earlier version first and unchanged (`census.py --keep`), because other
  shards point into it by offset.
- Relocated fields of the saved bodies are compared under a mask with the #115 fields; this is not a linked image.
- `harness/l/src/combos.rs` is a sweep: many of its rows match nothing. One further equal function is not registered: it is not a map reader and its type name in this harness is made
  up. Functions that equal windows another packet registered first are left out (`not_selected` in `census.json`).
- Some attempted row types are still open: rows holding two maps and rows with a string and a map differ only in which destructor stays out of line when the
  same value type is used under several keys; the 224-byte rows differ in loop register choice.

## Reproduce

Toolchain `rustc 1.95.0`, offline, vendored crates only. `offline.log` is the raw output of these commands.

```bash
for f in "" "--features second"; do
  RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked $f \
    --manifest-path research/work-items/RE-001-node115-p06-l1map-readers/harness/Cargo.toml --target-dir "$TMPDIR/pkt${f:+2}"
done
python3 research/work-items/RE-001-node115-p06-l1map-readers/census.py --verify --rebuild "$TMPDIR/pkt/release/deps,$TMPDIR/pkt2/release/deps"
python3 tools/run_tests.py --only tests/test_node115_p06_l1map_readers.py
```
