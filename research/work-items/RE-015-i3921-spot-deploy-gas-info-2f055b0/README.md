RE-015 / 3921: spot-deploy gas-auction reply builder 0x2f055b0 (component info-api)
===================================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete FDE 0x2f055b0..0x2f05b67 (1463 B, 342 instructions) matches a rebuilt function outside its 24
  relocation fields (96 bytes): 0 other differences, 1373 raw-equal bytes. The local constants it references are
  compared by content (the 2048-byte powers-of-ten table 0x7cab68, the u64-to-f64 masks 0x451210 / 0x450170, the panic
  Location 0x64768d8) and the four switch jump tables 0x642fe0 / 0x643250 / 0x6432b8 / 0x643348 entry by entry (see
  below). Newly registered, component info-api. Static analysis only; offline.log holds the commands and outputs.
- The GOT and call fields are not compared byte by byte: verify.py binds their destinations (one node address per
  symbol, GOT slots anchored), as in RE-012-i3921-spot-event-record-2f145c0, whose method this packet reuses.
- No progress gate is requested.

Observed
--------

- No direct callers. GOT slot 0x64e5060 holds 0x2f055b0; the owners table lists its users 0x2a56b40, 0x2a57250 and
  0x2a5b8c0 as component:info-api leads. The owners table gives 0x2f055b0 itself the lead component:assets from its one
  inlined Location, l1/src/spot_meta.rs:119:33, which is the inlined token lookup (Meta::token, get().unwrap()) also seen
  in 0x2f145c0.
- Arguments: result pointer, a record pointer, the spot metadata (token Vec at +0x20/+0x28, 0x158-byte rows, a decimals
  byte at +0x49) and a value that is passed on unchanged.
- The record: Option<u64> at +0x0, a 16-byte pair at +0x10 handed to GOT callee 0x14c2c50 (slot 0x64dffe8), a u64 at
  +0x28 and a token index at +0x30. 0x14c2c50 is base/src/bucket_guard.rs last_bucket_start_time
  (src/node115-base/src/bucket_guard.rs: first word bucket_millis, second last_bucket), which returns a NaiveDateTime.
- The record and the passed value go to GOT callee 0x3be5790 (slot 0x64e6ac8; RE-014-price-core-115), which returns a
  Result<u64, Error> of the shared 418-variant l1 Error (Ok niche 0x1a2). The Error drop is inlined (the four jump
  tables); it calls the local drops 0x2f06f20 (io::Error) and 0x2f06ff0 (a nested error enum).
- The result (0x38 B): +0x20 chrono timestamp() of the start time clamped at 0; +0x28 bucket_millis / 1000; +0x30 the
  +0x28 u64 / POW10[decimals]; +0x0 Option<f64> from the Ok value / POW10[decimals] (None on Err); +0x10 Option<f64> from
  the +0x0 Option<u64> / POW10[decimals]. The decimals byte is re-read after the GOT calls.

Inferred (model, harness/src/spot_meta.rs)
------------------------------------------

- The five result fields have the shape of the public spotDeployState gasAuction reply (startTimeSeconds,
  durationSeconds, startGas, currentGas, endGas), so the model calls the record GasAuction and the result GasInfo, and
  the owner is taken to be info-api (the builder of an info reply, reached only from info-api code). These names and the
  owner are inferences; the source file of the function itself is unknown (only Meta::token is known to be in
  l1/src/spot_meta.rs, and the model keeps its line 119).
- Source shapes that the bytes need: the record fields are copied by value at the start (node 115 loads them before the
  first call); the guard is bound by reference in the same pattern (the lea of +0x10 comes first); the timestamp goes
  through a by-reference helper (the NaiveDateTime and the Result share one stack slot); the conversion is a free
  function wei(meta, token, x) that looks the token up each time (the decimals byte is reloaded after the calls). A
  closure capturing the token reference, a let-bound start time or a destructure without the ref binding give 0.87 to
  0.997 normalized instruction similarity and other lengths (scratch probes, not committed).
- The l1 Error is the layout model of RE-001-i3925-vaults-error-drop (harness/src/tags.rs, copied unchanged). The
  GasAuction fields at +0x20 and +0x38 are unused here and are layout stand-ins.

Jump tables
-----------

- The rebuilt jump tables are R_X86_64_PC32 relocations against .text.gas_info, so rebuild_match.Object.constant cannot
  read them as data. verify.py records each entry's function offset (addend minus entry offset) and requires the node
  entry (table base plus signed 32-bit entry) to land on the function start plus that offset, for every entry from each
  table to the end of the table section (344 entry checks over the 4 tables). The jump-table control moves or drops one
  entry of each table and requires the check to fail (8 of 8 rejected).

Reproduction
------------

    python3 research/work-items/RE-015-i3921-spot-deploy-gas-info-2f055b0/verify.py --rebuild --self-test
    python3 research/work-items/RE-015-i3921-spot-deploy-gas-info-2f055b0/verify.py --jump-table-control
    python3 research/work-items/RE-015-i3921-spot-deploy-gas-info-2f055b0/verify.py

The first builds the locked dependencies and the model in an empty temporary directory (needs cargo/rustc 1.95.0,
offline), checks that the rebuild equals records.json and bodies.bin and runs 9 negative controls; the last checks the
saved records against the node without building.
