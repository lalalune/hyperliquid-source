# RE-002-node115-log4rs-console-vectored: log4rs console WriterLock write_all_vectored 0x4746200 (issue 11390)

Result: the 587-byte function at `0x4746200` (complete `.eh_frame` FDE) is relocation-qualified equal to the std 1.95.0
`io::Write::write_all_vectored` default method instantiated for log4rs 1.3.0 `append::console::WriterLock`, built with
rustc 1.95.0, ThinLTO, 16 codegen units, overflow checks, jemalloc and log4rs features `console_appender`,
`rolling_file_appender`, `compound_policy`, `fixed_window_roller`, `size_trigger`, `pattern_encoder` and `gzip`.
Every byte outside the 12 relocation fields is equal (587/587); 541 of 587 bytes are raw-equal. The relocation fields
are left unfilled in the stored body; none are taken from node 115.

Second record (added 2026-12-19): the 300-byte function at `0x474e140` (complete FDE) is relocation-qualified equal
to core 1.95.0 `drop_in_place<Vec<log4rs::encode::pattern::parser::Piece>>` from the same build: 300/300 outside the
8 relocation fields, 270 of 300 raw-equal.

Third and fourth records (added 2026-12-22): from a second project, `pinned/` (same source, log4rs feature
`file_appender` added, dependencies pinned to the versions node 115 carries per
`RE-002-node115-data-objects/versions.tsv`: anyhow 1.0.86, arc-swap 1.7.1, chrono 0.4.38, futures 0.3.31,
iana-time-zone 0.1.60, parking_lot 0.12.3 / parking_lot_core 0.9.10, slab 0.4.9, smallvec 1.13.2), the 58-byte
`0x474dde0` is relocation-qualified equal to core 1.95.0 `drop_in_place<log4rs::encode::pattern::parser::Piece>`
(58/58 outside 2 relocation fields, 50 raw-equal) and the 474-byte `0x474e6c0` to alloc 1.95.0
`<Vec<Vec<Piece>> as Drop>::drop` (474/474 outside 10 fields, 434 raw-equal). Packet totals: 4 functions,
1419 bytes, 1295 raw-equal; relocation fields are left unfilled, none are taken from node 115.

Fifth record (added 2026-12-22, same `pinned` build): the 150-byte `0x4748270` is relocation-qualified equal to core
1.95.0 `drop_in_place<Vec<log4rs::config::runtime::ConfigError>>` (150/150 outside 3 relocation fields, 138
raw-equal). census.py checks that its only direct caller `ConfigBuilder::build_lossy` `0x4748500` (registered) calls it,
that relocation field 0 reaches the variant jump table `0x7df924` and that all four table entries land inside the
function. Packet totals: 5 functions, 1569 bytes, 1433 raw-equal.
`0x474dde0` was registered before by `RE-015-i3921-descriptor-record` as a hand-written model of unknown type
(`descriptor stream record cleanup`, not raw-equal outside its fields); this packet replaces that window.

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
- In the first build (`cgu16`) the callees do not match: it has 140/241-byte `drop_in_place<Piece>` and a 458-byte
  `Vec::drop`, because `drop_in_place<Vec<Vec<Piece>>>` is inlined into `drop_in_place<Piece>`. The `pinned` build
  keeps it out (node `0x474dde0` tail-jumps to `0x474dae0`), giving both node sizes; census.py checks that tail jump.
- Exploration sweep (offline.log, scratch builds not stored): with crates.io-latest versions plus any one extra
  log4rs feature, or with the pinned versions and no extra feature, no 58-byte `drop_in_place<Piece>` appears; only
  pinned versions plus `file_appender` gave it. Which version pin matters is not isolated, and the sizes move
  between 140/144/241/301 bytes across variants, so this is a codegen-unit partitioning effect, not a source fact.
  `0x474dae0` (already registered by another packet under a probe-type label) has the same size and is
  relocation-qualified equal to this build's `drop_in_place<Vec<Vec<Piece>>>` (192 bytes, exploration check, not
  stored); it is not re-registered here.

## Inferences and unknowns

- The Piece type of `0x474e140` follows from the layout (80-byte elements, niche in the `Option<usize>` at offset 0
  giving Text = 2 with nothing to drop, Error = 3 with a String at +8, Argument holding `Vec<Vec<Piece>>` at +0x28)
  and from the `Parser::next` caller of its element drop. The current label of `0x474dde0` (descriptor stream record
  cleanup, type unknown) named other code; this packet now carries that extent with the compiled body.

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

    bash research/work-items/RE-002-node115-log4rs-console-vectored/build.sh OUT_A   (builds OUT_A/cgu16 and OUT_A/pinned)
    bash research/work-items/RE-002-node115-log4rs-console-vectored/build.sh OUT_B
    python3 research/work-items/RE-002-node115-log4rs-console-vectored/census.py --write OUT_A OUT_B
    python3 research/work-items/RE-002-node115-log4rs-console-vectored/census.py
    python3 tools/run_tests.py --only tests/test_log4rs_console_vectored_115.py
