# RE-005: the drain's freeze-block flush of the withdraw ledger recorder, and its events-line writer 0x4e3d4a0, interpreted

- Component ID: bridge, withdrawals (#3917). When the drain flag is set
  (the freeze block, `../ledger-drain-freeze-flag/`), the end-of-block drain
  `0x51fd0d0` (`../ledger-recorder-drain/`) syncs each recorder's stream
  through `0x14c3950`, `0x1533e80` and `0x14c4d00`. The withdraw ledger
  recorder at `self+0x798` writes its events line with `0x4e3d4a0`. Both
  earlier bridge packets left the flush out of the bridge model.
- Prior work this packet builds on. The helpers and the writer are
  `foundation` identity windows: `node115-fp-foundation-liner-14c3950`,
  `node115-foundation-liner-1533e80`, `node115-w20-unattributed-a-14c4d00`
  and `-1538380`, and `node115-fp-abci-latency-record-4e3d4a0` (with
  `-4e3d2c0` and `-4e3b880`). Their behaviour was read before:
  `RE-017-node115-capture-append-open` (the open flags),
  `RE-017-node115-capture-short-write` (the write loop),
  `RE-001-node115-foundation-liner` and `src/node115-base/src/liner.rs` (the
  lazy stream), `RE-001-node115-foundation-daily-liner` (the rotation
  `0x1546570`), `RE-001-node115-foundation-stream-release` (`0x4e507b0`),
  `RE-008-output-flags-115` (the constructor `0x51cf360` sets the byte
  `0x64ffe50`), `../ledger-recorder-constructor/` (the constructor
  interpreted: byte `+0xaa` of every recorder and the global byte, in 464
  rows) and `RE-008-line-writer-consumer-115` (the same two-byte sync gate
  in another writer).
- New here: the drain's sync of recorder `+0x798` interpreted with the
  three helpers as target code (15 rows), the ten sync sites of the drain,
  the 14 rows of `0x4e3d4a0` itself, and `RecordingLedger::end_block`, which
  adds the freeze-block flush to the bridge model. The lazy, flush and drop
  units re-derive the prior readings on this path. They agree with them
  and claim nothing new.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: the repository base is in
  `offline.log`. There is no upstream source. `RecordingLedger::end_block`,
  `LineWriter::flush` and the test are independently authored. The flush
  model in the test is std's `BufWriter<W>::flush` on Rust 1.95.0.
- Claim status: the rows are observations of target instructions
  interpreted by `tools/x86_115.py` under the recording stubs below. The
  stub contracts are assumptions. Pinned bytes, FDE extents, slot
  relocations, GLOB_DAT symbols, direct calls, the static error at
  `0x63fd680`, the panic Location, the sibling-writer comparison and the
  `.text` search for users of `0x64ffe50` are observations checked by
  `verify.py`. The values the constructor gives the two gate bytes are
  observations of `../ledger-recorder-constructor/`. The name
  `disable-output-file-buffering` for its argument byte `+0x20` comes from
  RE-008. Reading the stream as `{path:
  String, writer: Option<BufWriter<File>>}`, the 16 bytes at `rsp+8` as std
  unix `OpenOptions`, `0x1533e80` as `BufWriter::flush_buf`, `0x14c4d00` as
  the `io::Error` drop and the 6 template bytes at `0x4304a5` as `"{}: {}"`
  are inferences from the layouts and the rows. They agree with the source
  whose rebuild backs the `foundation` window of `0x14c3950`
  (`panic!("{path}: {error}")` in `src/node115-base/src/liner.rs`).
- Scope included: the complete FDEs of `0x14c3950` (`..0x14c3ab2`, 354 B),
  `0x1533e80` (`..0x1533fda`, 346 B), `0x14c4d00` (`..0x14c4dd1`, 209 B), its
  twin `0x1538380` (`..0x1538451`), the open-failure panic `0x14c3ac0`
  (`..0x14c3b27`) and `0x4e3d4a0` (`..0x4e3d67d`, 477 B), all interpreted,
  and the drain `0x51fd0d0` interpreted with the three helpers real. Scope
  excluded: the bodies of `0x15b6b70` (the open), `0x14c48d0` (the old
  writer's drop), the rotation `0x1546570`, the stream constructor
  `0x14c3b30`, the stream drop `0x4e507b0` and the line serializer
  `0x50e91b0`. Also excluded are the landing pads (the `close` of the new
  fd at `0x14c3aa4` on unwind), the slice-index panics of `0x1533e80`, which
  no row reaches, and the syncs of the drain's other nine streams, whose
  call sites are only listed. Both gate bytes of `0x4e3d4a0` come from the
  constructor `0x51cf360` (see "Who sets the two gate bytes" below): byte
  `+0xaa` is 1 in each of the eight ledger recorders it builds, and
  `0x64ffe50` is 1 exactly when `--disable-output-file-buffering` is set.

## Harness (assumptions, stated once)

- Static image and interpreter: `tools/x86_115.py`, with the local `shld`
  decode of `../ledger-recorder-emulation/verify.py` (imported, as are its
  drain constants and clocks).
- Stream W (0x38 bytes of 0x77): the path String (cap 0x40, ptr, len 23,
  text `synthetic/data/20261217`) at `+0`, the writer word at `+0x18`. An
  open writer is (cap 0x4000, buffer, len) at `+0x18`, panicked byte 0 at
  `+0x30` and fd 0x2a at `+0x34`. The buffer holds the bytes 0, 1, 2, ...,
  so the first byte of a write is its offset into the pending bytes.
- Stubs: `alloc` (slot `0x64df480`) bumps an arena and can be made to fail
  for a size. `dealloc`, `memcpy`, `memmove`, `close` and
  `handle_alloc_error` record. The GLOB_DAT `write` answers each call with
  the next scripted step (a count, or -1 with an errno that
  `__errno_location` then returns), and records the fd, the buffer offset,
  the count and the panicked byte at call time. An unscripted write halts
  the row. The open `0x15b6b70` records the 14 option bytes and the path it
  receives and writes `Ok(fd)` (dword 0, fd at `+4`) or `Err(Os(errno))`
  (dword 1, error word at `+8`). `0x14c48d0` records its argument. The panic
  entry (slot `0x64df6b8`) records the template, both arguments with their
  formatters and the Location, and ends the row.
- Drain rows: the drain harness of `../ledger-recorder-drain/` with the
  eight line writers stubbed, every recorder but ours None, and our stream
  at `self+0x7e0` (recorder `+0x48`). The shift byte `self+0xb68` is set
  per row. With it set, a buffer-mode drain runs the chrono helpers
  `0x15ed960`, `0x162a9a0` and `0x16290d0` as target bytes, as that
  packet does.
- Writer rows: recorder R (0xb0 bytes) with the stream at `+0x48`, date A
  at `+0x98`, last time A at `+0x9c`, hour flag and hour 0 at `+0xa8`, and
  the sync byte at `+0xaa`. The `.bss` byte `0x64ffe50` (GOT `0x64e0f88`)
  is set per row. The rotation (slot `0x64e0f80` = `0x1546570`) writes
  `None` (word `i64::MIN` at `+8`) or (date B, hour, path) to its output.
  The stream constructor (slot `0x64e0020` = `0x14c3b30`) returns the moved
  path, writer `None` and a filler tail of (60, 0, 0). `0x4e507b0` and
  `0x50e91b0` record their arguments.

## Evidence (observations)

The lazy writer `0x14c3950(W) -> &mut BufWriter<File>` (9 rows):
- `xor eax,eax; cmp rax,[rdi+0x18]; jno 0x14c3a3b`. `0 - word` overflows
  only for `i64::MIN`, so every other word (0x4000, 0, i64::MIN+1,
  i64::MAX) returns `W+0x18` with no call.
- For `i64::MIN` it stores the qword `0x1b600000000` at `rsp+8` (custom
  flags 0, mode 0o666), zeroes the six bytes at `rsp+0x10`, then sets
  `rsp+0x12` and `rsp+0x14` to 1 (`0x14c3994`, `0x14c3999`), which are
  bytes `+0xa` and `+0xc` of the options. The open receives
  `00000000b6010000000001000100`. Read as std's unix `OpenOptions`, these
  are read 0, write 0, append 1, truncate 0, create 1 and create_new 0.
- It clones the path: `alloc(len)` and `memcpy` (no allocation for an
  empty path, pointer 1), and passes the clone, with capacity = length, by
  reference to `0x15b6b70(rsp+0x20, &options, &path)`.
- Result dword 1 (`0x14c39fa`) is an error: `0x14c3ac0(&W, error)` panics
  with the template at `0x4304a5` (`c0 02 3a 20 c0 00`), the path's bytes
  (`[W+8]`, `[W+0x10]`, shown by `0x1500960`) and the error (shown by
  `0x5ca84b0` through slot `0x64df4b0`) at `base/src/liner.rs:75:29`
  (Location `0x63f8e10`).
- On `Ok`: the fd is the dword at `rsp+0x24`. It allocates 0x4000
  (`0x14c3a05`; failure is `handle_alloc_error(1, 0x4000)`), calls
  `0x14c48d0(W+0x18)` on the old `None` word, then stores capacity 0x4000,
  the buffer, length 0, panicked 0 and the fd (`0x14c3a20..0x14c3a38`).
- A failed path allocation is `handle_alloc_error(1, len)` before the open.

The flush `0x1533e80(B)`, B = `W+0x18` (10 rows):
- Length 0 returns `Ok` (0) with no call.
- Each pass sets the panicked byte `B+0x18` to 1, calls `write(fd = dword
  B+0x1c, ptr + written, len - written)` through GLOB_DAT `0x64dffc0`, then
  clears the byte. Every recorded write saw panicked = 1.
- -1 reads errno through `__errno_location` (GLOB_DAT `0x64dffc8`) and makes
  `Os(errno)` (`errno << 32 | 2`). `EINTR` (4) drops it with `0x1538380` and
  retries at the same offset. Any other errno is returned.
- 0 returns the static `SimpleMessage` at `0x63fd680`: kind byte 0x17 and
  the text "failed to write the buffered data" (`0x4669ee`, 33 bytes).
- A positive count advances `written` until it reaches `len`.
- On every exit after a partial write, the unwritten bytes move to the
  front (`memmove(ptr, ptr + written, len - written)`) and the length becomes
  their count. A complete write leaves length 0 without a `memmove`.

| Scenario | Writes | Result | Buffer after |
|---|---|---|---|
| empty | - | Ok | len 0 |
| full | 100 | Ok | len 0 |
| short then rest | 40, 60 | Ok | len 0 |
| short, short, rest | 1, 1, 98 | Ok | len 0 |
| EINTR then full | EINTR, 100 | Ok | len 0 |
| EINTR, short, EINTR, rest | EINTR, 50, EINTR, 50 | Ok | len 0 |
| zero first | 0 | WriteZero | len 100 |
| short then zero | 40, 0 | WriteZero | len 60, head byte 40 |
| EIO first | EIO | Os(5) | len 100 |
| short then ENOSPC | 30, ENOSPC | Os(28) | len 70, head byte 30 |

The drop `0x14c4d00(&error)` (7 rows, identical for its twin `0x1538380`):
tags 0 (static message), 2 (Os) and 3 (Simple) free nothing. Tag 1 (a
custom box at `word - 1`) calls the vtable's drop if it is not null, frees
the payload when the vtable size is not 0, then frees the 0x18-byte box.
The payload's third dealloc argument is `tzcnt(align)` when the alignment
exceeds the size or is at least 0x11, and 0 otherwise.

The drain's sync of recorder `+0x798` (15 rows). The block `0x51fe0e8`
tests the flag byte, skips a `None` stream (`[rbx+0x7e0]` = r15), and calls
`0x14c3950(rbx+0x7e0)`, `0x1533e80` on the result and, for an error,
`0x14c4d00`. In the rows:
- Flag 0 writes the line and does not sync. Flag 1 syncs after the line.
- An event-line or block-line recorder writes no line but still syncs.
- A `None` stream does not sync. A `None` recorder (`0x51fdea0`) or no
  block time (`0x51fd0e1`) skips the clock, the line and the sync. A
  recorder that is not in buffer mode (`js 0x51fe0e8` at `0x51fdeb5`) goes
  straight to the flag test.
- No block time skips the sync in all three modes (`flag1_no_block_time`,
  `flag1_event_line_no_block_time`, `flag1_block_line_no_block_time`): the
  test at `0x51fd0e1` comes before any recorder.
- The shift byte does not gate the sync. With `self+0xb68` = 1, a
  buffer-mode recorder reads it (`0x51fdebb`), shifts the line's local
  time and still syncs (`flag1_buffer_shift`, the same calls as
  `flag1_pending`). An event-line recorder never reads it and syncs
  (`flag1_event_line_shift`).
- An unopened stream opens during the sync. The stubbed line writer adds
  no bytes, so the new buffer is empty and the flush makes no write. An
  open error panics inside the drain.
- `EIO` and a short write followed by a zero write are dropped. The
  remainder stays buffered (13 bytes after 10 of 23 for the latter).

The drain calls `0x14c3950` at ten sites, each followed by `0x1533e80` and
`0x14c4d00`: receivers `rbx+0x3f8`, `+0x4c0`, `+0x588`, `+0x650`, `+0x718`,
`+0x7e0`, `+0x8a8`, `+0x970`, `+0xa50` and `rbx+rax+0x48`. The first eight
are the eight recorders' `+0x48` streams.

The events-line writer `0x4e3d4a0(R, &time, line)` (14 rows):
- It always calls the rotation first: `0x1546570(out, R, &time)`.
- With a `None` stream (`[R+0x48]` = `i64::MIN`) it only frees the
  rotation's path (when it has one with nonzero capacity) and returns. It
  writes no line, keeps the date and last time, and does not sync.
- With a stream, a rotation path replaces it. `0x14c3b30` builds a new
  0x50-byte stream from the path, `0x4e507b0` drops the old one, the new one
  is copied to `R+0x48`, and the date dword, hour flag and hour go to
  `R+0x98`, `R+0xa8` and `R+0xa9`. Then `0x50e91b0(R+0x48, &time, line)`
  writes the line and the 12 time bytes go to `R+0x9c`.
- It then syncs (`0x14c3950`, `0x1533e80`, `0x14c4d00`) only when the byte
  `R+0xaa` is nonzero, the byte `0x64ffe50` is nonzero and the stream is
  not `None`. Either byte alone does not sync. A rotation in the same call
  leaves an unopened stream, so the sync opens the new path (fd 0x2b in
  `rotation_both_flags`).
- `0x4e3d2c0` and `0x4e3b880` are also 477 bytes and decode to the same
  114 instructions. Branch targets are compared relative to each start,
  and the only difference is the line call at `+0x13c` (`0x50e6e50` and
  `0x50e3c30`).

Who sets the two gate bytes. `../ledger-recorder-constructor/` interprets
the constructor `0x51cf360` on 464 flag combinations. Slot 5
(`self+0x798`, `misc_events`) holds a writer with byte `+0xaa` = 1 in all
268 rows that enable it (136 event-line, 66 buffer, 66 block-line). Its
global flush column equals the `disable-output-file-buffering` argument
byte `+0x20` in all 464 rows (422 with 0/0, 42 with 1/1). `verify.py`
checks the bytes behind both results and adds a search of the whole
`.text`:
- `0x51cf3da`: `cmp byte [rsi+0x20], 0; je 0x51cf3ea`, then `mov rsi,
  [rip+0x1311ba1]` (slot `0x64e0f88`) and `mov byte [rsi], 1`.
- `0x51d01c8..0x51d01ec`: the `misc_events` writer is built through slots
  `0x64e0f98` (`0x1546700`) and `0x64e0fa0` (`0x1546000`) into
  `rsp+0x288`, then `mov byte [rsp+0x332], 1` sets its `+0xaa`. The
  helper `0x1546700` stores `+0xaa` = 0 (`0x1546970`) before that.
  Neither the rotation `0x1546570` nor `0x4e3d4a0` has a destination
  operand that covers `+0xaa`.
- `0x64ffe50` is in `.bss` (NOBITS, zero at load), and the RELATIVE slot
  `0x64e0f88` is the only relocation that names it. In `.text`, 105 offsets
  hold four bytes that would resolve to the slot or the byte. Each
  candidate's FDE (93 functions) is decoded linearly with capstone. 101 are
  `mov r64, [rip+slot]` loads. In 100 of them the next instruction reads
  the byte with `movzx`. The only store through the slot is the
  constructor's at `0x51cf3e7`. No operand names `0x64ffe50` itself. Three
  candidates are `mov byte [rip+...], 1` stores to the next byte,
  `0x64ffe51` (`0x2c74447`, `0x5488ecd`, `0x548bfc2`), and one sits inside
  `movups xmm1, [rsp+0x250]` (`0x3ffd9ba`).

With the constructor's values, `0x4e3d4a0` syncs the withdraw recorder's
stream after every events line exactly when `--disable-output-file-buffering`
is set and the stream is not `None` (writer row `both_flags`). Without the
flag it writes the line and leaves it buffered (`local_flag_only`). This
rests on one assumption: no code outside the functions checked here
rewrites recorder byte `+0xaa` after the constructor. The search above
covers `0x64ffe50` only.

Byte controls: every patch changes at least one row of its unit
(`records.json`, `controls`).

| Control | Patch | Rows changed |
|---|---|---|
| lazy `jno` to `jo` | `0x14c396e` 0x81 to 0x80 | 9/9 |
| mode 0o644 | `0x14c397c` 0xb6 to 0xa4 | 4/9 |
| append off | `0x14c3998` 0x01 to 0x00 | 4/9 |
| create off | `0x14c399d` 0x01 to 0x00 | 4/9 |
| error tag 0 | `0x14c39fe` 0x01 to 0x00 | 4/9 |
| buffer 0x4001 | `0x14c3a06` 0x00 to 0x01 | 3/9 |
| capacity 0x2000 | `0x14c3a25` 0x40 to 0x20 | 2/9 |
| fd at `+0x30` | `0x14c3a3a` 0x34 to 0x30 | 2/9 |
| zero write `je` to `jne` | `0x1533ec7` 0x74 to 0x75 | 10/10 |
| panicked byte 0 | `0x1533edb` 0x01 to 0x00 | 9/10 |
| error tag 3 | `0x1533f0b` 0x02 to 0x03 | 2/10 |
| retry on errno 5 | `0x1533f20` 0x04 to 0x05 | 10/10 |
| remaining at `+0x18` | `0x1533f78` 0x10 to 0x18 | 2/10 |
| drop tag mask 1 | `0x14c4d0f` 0x03 to 0x01 | 7/7 |
| alignment threshold 0x21 | `0x14c4d62` 0x11 to 0x21 | 1/7 |
| box size 0x10 | `0x14c4d70` 0x18 to 0x10 | 4/7 |
| drain flag `je` to `jne` | `0x51fe0eb` 0x74 to 0x75 | 15/15 |
| drain stream word `+0x7e8` | `0x51fe0f0` 0xe0 to 0xe8 | 15/15 |
| drain receiver `+0x7e8` | `0x51fe0f9` 0xe0 to 0xe8 | 15/15 |
| drain error test `je` to `jne` | `0x51fe10d` 0x74 to 0x75 | 8/15 |
| drain block-time test `je` to `jne` | `0x51fd0e9` 0x84 to 0x85 | 15/15 |
| drain mode test `js` to `jns` | `0x51fdeb6` 0x88 to 0x89 | 15/15 |
| writer `jno` to `jo` | `0x4e3d4f1` 0x71 to 0x70 | 14/14 |
| rotation `None` test `je` to `jne` | `0x4e3d51f` 0x84 to 0x85 | 14/14 |
| date at `+0x94` | `0x4e3d5a0` 0x98 to 0x94 | 3/14 |
| time at `+0x94` | `0x4e3d5f2` 0x9c to 0x94 | 10/14 |
| local byte `je` to `jne` | `0x4e3d5fe` 0x74 to 0x75 | 14/14 |
| global byte `je` to `jne` | `0x4e3d60c` 0x74 to 0x75 | 14/14 |
| stream check `je` to `jne` | `0x4e3d611` 0x74 to 0x75 | 5/14 |

## Reproduce

From the repository root. `verify.py` needs Python 3 (standard library,
`tools/x86_115.py`, and numpy with capstone 5 for the `.text` search). The
test needs Rust 1.95.0. The node binary is read as bytes and never
executed.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-writer-sync/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml --test ledger_writer_sync_emulated
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-writer-sync/rust_mutants.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/ledger-writer-sync && sha256sum -c MANIFEST.sha256)
~~~

Pass `--write` to `verify.py` to regenerate `oracle.tsv` and `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS: 55 rows, 29/29 byte controls detected,
  the twin `0x1538380` equal on all 7 drop rows. The new test passes (3
  tests), and so does the whole bridge crate, including the two existing
  writers that gained `flush`. `rust_mutants.py` kills 8/8 mutants. The
  outputs are in `offline.log`.
- Proof of change: this packet, `RecordingLedger::end_block`,
  `LineWriter::flush` and the contract of `LineWriter::events_line` in
  `src/bridge/src/finalized_withdrawal.rs`, and
  `src/bridge/tests/ledger_writer_sync_emulated.rs`.
- Runtime logs: static interpretation only. There was no captured
  execution, networking, keys or datasets.

## Implementation and comparison

`RecordingLedger::end_block(freeze)` runs `drain_block` and then, when
`freeze` is set, the block time is known and the recorder exists, calls
`LineWriter::flush` on the recorder's writer. Buffer mode is not required:
an event-line or block-line recorder jumps straight to the flag test (`js
0x51fe0e8` at `0x51fdeb5`). The `LineWriter` trait gains `flush`, and the two
existing test writers implement it with a panic, because their rows never
flush. The per-line sync of `0x4e3d4a0` belongs to the writer, not to the
drain. The doc of `LineWriter::events_line` now says so: an implementation
for a recorder of `0x51cf360` must flush after the line when
`--disable-output-file-buffering` is set.

The test's writer models the stream: a path and an `Option<BufWriter>` over
a scripted file. On first use it opens with append, create and mode 0o666,
panics with `"{path}: {error}"` on failure, and gets a 0x4000-byte buffer.
Its flush is std's `BufWriter::flush`, and an error is dropped. This is the
reading of `Liner::writer` and `Liner::flush` in
`src/node115-base/src/liner.rs`, whose rebuild backs the `foundation`
window of `0x14c3950`. The test re-implements it over a scripted file
instead of importing it, so that every write can be compared with a row. Both sides are reduced to what the
file system sees: the line, the open (options bytes and path), each write
(fd, offset, count, result), the dropped error, a panic and the buffer left
behind. The interpreter's helper entries, the path clone, the buffer
allocation, the old writer's drop, the dropped `EINTR` errors and the
`memmove` are harness detail and are not compared. `0x1533e80` sets the
panicked byte around every write, and the test requires panicked = 1 in
every recorded write.

- `std_buffered_flush_matches_the_interpreted_0x1533e80`: the 10 flush
  rows.
- `end_block_matches_the_interpreted_drain_flush`: the 15 drain rows. The
  model takes the flag, the block time, the shift byte, the recorder and
  the mode from each row's setup. The test also requires flagged rows with
  no block time in all three modes and with the shift byte set in buffer
  and event-line mode.
- `the_comparison_rejects_divergent_models`: a flush that trusts one write
  call and always empties the buffer differs on 5 named rows. Other open
  options (append off, create off, mode 0o644) are absent from the open
  row. A model that ignores the freeze flag, in either direction, fails
  the flag rows. A tampered remainder after a short then zero write fails.
- `rust_mutants.py`: eight mutants of `end_block` (flush without the flag,
  flush without a block time, a missing block time that blocks only the
  buffer-mode flush, a shift byte that suppresses the flush, flush only in
  buffer mode, no flush, two flushes, and the flush before the line). The
  third is killed by `flag1_event_line_no_block_time` and the fourth by
  `flag1_buffer_shift`. An earlier version of this packet had no such rows,
  and both mutants survived it (review of `0d3bec25ac`).

The lazy and writer units have no library model. The writer's rotation and
line serializer are stubbed, and the test only models the stream that its
sync tail reaches.

## Results and limitations

The metrics:
- 55 rows interpreted: lazy 9, flush 10, drop 7 (and 7 identical twin
  rows), drain 15, writer 14. No halts and no unused scripted writes.
- 29/29 byte controls detected.
- 15 pinned instruction runs, 17 FDE extents, 16 slot relocations (11
  RELATIVE, 5 GLOB_DAT), 12 direct calls, 10 drain sync sites.
- `0x64ffe50`: one relocation, 101 slot loads in `.text` (100 byte reads,
  1 store, the constructor's at `0x51cf3e7`), no direct operand.

This is interpretation of target bytes under stubbed callees. It is not
native execution and not binary equivalence. It compares no byte window
and registers none: the functions it reads are already `foundation`
windows. The bridge identity gate does not move. These remain open here:
- the bodies of `0x15b6b70` and `0x14c48d0`, which are stubbed
- whether any code other than the functions checked here writes recorder
  byte `+0xaa` after the constructor (the constructor's value, 1, is
  resolved above)
- the drain's other nine syncs, including `rbx+0xa50` and the
  `rbx+rax+0x48` loop

No progress gate is requested. Next question (identity, the open gate):
the bridge core functions that are still unregistered, such as the
tracker `0x368a570` (1,884 B) and `0x413b940` with its copies `0x5281fd0`
and `0x21fe290` (679 B each).
