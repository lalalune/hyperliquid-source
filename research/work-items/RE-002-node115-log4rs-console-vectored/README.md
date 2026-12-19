# RE-002-node115-log4rs-console-vectored: log4rs console WriterLock write_all_vectored 0x4746200 (issue 11390)

Result: the 587-byte function at `0x4746200` (complete `.eh_frame` FDE) is relocation-qualified equal to the std 1.95.0
`io::Write::write_all_vectored` default method instantiated for log4rs 1.3.0 `append::console::WriterLock`, built with
rustc 1.95.0, ThinLTO, 16 codegen units, overflow checks, jemalloc and log4rs features `console_appender`,
`rolling_file_appender`, `compound_policy`, `fixed_window_roller`, `size_trigger`, `pattern_encoder` and `gzip`.
Every byte outside the 12 relocation fields is equal (587/587); 541 of 587 bytes are raw-equal. The relocation fields
are left unfilled in the stored body; none are taken from node 115.

Second record (added 2026-12-19): the 300-byte function at `0x474e140` (complete FDE) is relocation-qualified equal
to core 1.95.0 `drop_in_place<Vec<log4rs::encode::pattern::parser::Piece>>` from the same build: 300/300 outside the
8 relocation fields, 270 of 300 raw-equal. Packet totals: 2 functions, 887 bytes, 811 raw-equal.

## Observations (offline.log, census.py)

- `0x4746200` is the slot at `0x64950e0` of the vtable whose previous slots `0x64950d0` and `0x64950d8` hold the
  registered log4rs `WriterLock` `flush` (`0x47475c0`) and `write_all` (`0x4747680`); census.py checks all three
  `R_X86_64_RELATIVE` relocations.
- Both `WriterLock` arms call one function, `StdWriterLock::write` `0x474a5f0` (registered), through GOT slot
  `0x64eaf98`; the error path calls `drop_in_place<io::Error>` `0x4746700` (registered) by reference.
  census.py checks that the relocation fields reach that slot and that call target.
- Two independent builds (`build.sh`) give the same body; `census.py --write` extracts it from the post-ThinLTO
  object files and verifies it against the authenticated capture.
- Negative control (offline.log): the same project without the `gzip` feature gives no relocation-qualified match.
  Exploration probes (not stored) with log4rs `all_components` or only `console_appender` + `pattern_encoder` gave
  842/843 and 627-byte instances.

- `0x474e140`: relocation field 1 reaches `0x474e6c0` and field 4 reaches `0x474dde0`; in the build those fields
  name `<Vec<T> as Drop>::drop` and `drop_in_place<Piece>` (objdump in offline.log). census.py checks both referents
  and that the registered log4rs `Parser::next` `0x4744b60` contains a direct call to `0x474dde0`.
- The callees themselves are not matched here: node `0x474dde0` is 58 bytes (it tail-jumps to `0x474dae0`) and
  `0x474e6c0` is 474 bytes; this build has 140/241-byte `drop_in_place<Piece>` and a 458-byte `Vec::drop`.
  `0x474dae0` (already registered by another packet under a probe-type label) has the same size and is
  relocation-qualified equal to this build's `drop_in_place<Vec<Vec<Piece>>>` (192 bytes, exploration check, not
  stored); it is not re-registered here.

## Inferences and unknowns

- The Piece type of `0x474e140` follows from the layout (80-byte elements, niche in the `Option<usize>` at offset 0
  giving Text = 2 with nothing to drop, Error = 3 with a String at +8, Argument holding `Vec<Vec<Piece>>` at +0x28)
  and from the `Parser::next` caller of its element drop. The current label of `0x474dde0` (descriptor stream record
  cleanup, type unknown) names other code; that window belongs to another packet and is not changed here.

- Which log4rs features node 115 enables is inferred: its strings name `append/rolling_file/mod.rs`,
  `policy/compound/roll/fixed_window.rs`, `encode/pattern/mod.rs` and `encode/writer/ansi.rs`, and it contains
  miniz_oxide 0.8.9 (a flate2 backend). The feature set changes how log4rs is split into codegen units, which
  plausibly decides whether the two identical writer `write` bodies are merged and whether the `io::Error` drop
  stays shared; that mechanism is not proven here.
- `src/main.rs` is a stand-in logger set-up (console + rolling file); the node own log4rs configuration is not
  recovered and nothing else from this build is claimed.
- Owner: std default method instantiated for a log4rs type; registered as component `foundation`, dependency
  `vendored-crates`, like the other log4rs `WriterLock` windows. No first-party credit.

## Reproduce

    bash research/work-items/RE-002-node115-log4rs-console-vectored/build.sh OUT_A
    bash research/work-items/RE-002-node115-log4rs-console-vectored/build.sh OUT_B
    python3 research/work-items/RE-002-node115-log4rs-console-vectored/census.py --write OUT_A OUT_B
    python3 research/work-items/RE-002-node115-log4rs-console-vectored/census.py
    python3 tools/run_tests.py --only tests/test_log4rs_console_vectored_115.py
