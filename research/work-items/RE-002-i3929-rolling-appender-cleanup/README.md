# RE-002 #3929 · Rolling file appender cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. The only new window
is `[0x15acde0,0x15acfa5)`, foundation / vendored-crates (#11389).
Addresses are ELF VAs.

## Evidence

The [dispatch census](../RE-002-node115-hashbrown-io-dispatch-qualified/)
left the rolling appender destructor unmatched. The [earlier reader
study](../RE-015-node115-second-structure-readers/) located a 112-byte
record with two erased values and an apparent buffer drain. Three
independent checks connect them.

* The table at `0x63ffc70` has this destructor, size 112 and alignment 8.
  Its next three relative relocations resolve to the registered log4rs
  RollingFileAppender Debug formatter `0x474d260`, Append::append
  `0x474d4c0` and flush `0x15b4cf0`. The [writer
  study](../RE-002-node115-hashbrown-io-dispatch-raw/) independently
  identifies the flush slot.
* In the [log stream builder](../RE-001-node115-foundation-log-stream-path/)
  at `0x15a3b90`, the LEA at `0x15a622c` passes RSP+192 to the direct
  cleanup call at `0x15a6234`.
* [appender.rs](appender.rs) uses ordinary Rust field layout and compiler
  drop glue. A mutex protects an optional buffered file writer and count.
  The path and two erased owners precede it in memory. The writer drops
  first. At +64 the absent niche skips the writer. At +88 a nonzero
  panicked flag skips flushing. The calls at `0x15ace04` and
  `0x15ace15` target the registered [BufWriter::flush_buf](../RE-009-i3910-paths41/)
  and I/O error destructor. The writer buffer is freed and the descriptor
  at +92 is passed to the imported close function. The path and two
  boxed owners then drop in sequence.

The two indirect destructor calls have distinct cleanup pads. The first
at +124 routes to +379 to free its allocation and then release the other
owner. The second at +189 routes to +326. If flushing or destroying an
I/O error unwinds, +259 still releases the buffer and descriptor. Both
cleanup calls to `0x15a8dc0` route a further unwind to +447. The replay
checks all seven LSDA rows plus CIE, CFA, personality, types and filters.

## Scope and controls

This is an independent layout model. The lock implementation, unused
counter, append flag, erased traits and exact dependency version cannot
be recovered from this destructor alone. The two erased fields use
`Box<dyn Any>` as a stand-in. The allocation shim follows the
[collector probe](../RE-001-i3906-btree-key-collector/probe.rs).
The calls bind to observed helper addresses. The model's own flush
helper is 343 bytes versus 346 in the node. The registered helper
evidence supplies that identity. No child receives new credit.

With rustc 1.95.0 the 453-byte function matches 385 bytes raw and
385/385 bytes outside 17 four-byte relocations. Applying six PLT32
and eleven GOTPCREL bindings, each with addend -4, gives 453/453.
The verifier checks `close` in .rela.dyn and `_Unwind_Resume` in
.rela.plt. Reducing the cold callsite threshold from 100 to 25 gives
389 bytes. Tests also reject a moved writer, substituted callees,
bad field metadata and changed unwind records.

## Reproduction

From the repository root with Python 3, rustc 1.95.0 and the
x86_64-unknown-linux-gnu standard library, run

```sh
d=research/work-items/RE-002-i3929-rolling-appender-cleanup
python3 "$d/replay.py" | diff -u "$d/offline.log" -
python3 -m unittest discover -s tests -p test_rolling_appender_cleanup_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two clean object builds must agree before comparison. Use `--write`
to regenerate records.json and placed.bin. The replay never runs
the captured executable or the compiled probe.
