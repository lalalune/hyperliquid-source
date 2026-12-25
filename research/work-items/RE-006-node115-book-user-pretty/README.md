RE-006 · node #115 book user state writers for pretty JSON (4 functions)
=========================================================================

- Component ID: orderbook (issue 3915; found from the vendored-crates part list of issue 11389).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14), serde 1.0.229, serde_json 1.0.154 with the `raw_value` feature, from the
  vendored crates in src/ (probe/Cargo.toml); own probe code in [probe/](probe/). The probe is the one of
  [RE-006-node115-book-user-writers](../RE-006-node115-book-user-writers/) (the MessagePack writers of the same state) with
  one added entry point, `book_ser::pretty`, which writes a `Row` through `serde_json::to_writer_pretty`, and a stand-in
  clone that reads `self`.
- Claim status: observation for bytes, offsets, key order and callees; inference for the source shape and types.
  Partial, no gate change.

Registered (1,780 bytes)
------------------------

| Address | Bytes | Clone called | Conversion called | Cleanup called | Market |
|---|---|---|---|---|---|
| 0x23faa60 | 445 | 0x2454c10 | 0x2399fa0 | 0x243a4f0 | perp |
| 0x23fac20 | 445 | 0x2454d90 | 0x2399e30 | 0x243a590 | spot |
| 0x38cf7b0 | 445 | 0x39161e0 | 0x38774d0 | 0x38fe7b0 | spot |
| 0x38d01e0 | 445 | 0x3916060 | 0x3877640 | 0x38fe710 | perp |

The market follows [RE-006-book-convert-3877250](../RE-006-book-convert-3877250/) (0x38774d0 spot, 0x3877640 perp);
the two low rows call bodies registered as copies of those conversions, as in the MessagePack packet.

Observations
------------

- Same shape as the MessagePack writers: clone the state (`&self` passed in rsi), convert the clone into the wire value,
  write it, drop the wire value on every path.
- The serializer is `&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`: indent counter at +0x18 (its overflow
  check panics with a location naming `z_vendor/serde_json/src/ser.rs`, line 2022, column 9), `has_value` at +0x20, then
  an opening brace byte 0x7b.
- `Compound` is two words with a tag byte at +0: `WORD 0x100` is the `Map` variant with state `First`; any other tag
  returns `Error::syntax(10, 0, 0)`. That is the `RawValue` arm, so serde_json was built with `raw_value` (and without
  `arbitrary_precision`, which would add a second arm).
- Keys in order `b`, `r`, `U`, `u`, each through its own out-of-line field writer; `end` is out of line too.

Relocations are in [records.json](records.json): 76 fields, 46 equal, 30 calls to a registered window (identified by the
window at the destination; the probe own callee compiles to a different body there).

Controls
--------

`packet.py --check` rejects one-bit changes outside the relocation fields and one-byte shifts. `controls.sh` rebuilds the
probe with one change each; sizes in [offline.log](offline.log): as committed 445 bytes; serde_json without `raw_value`
372 bytes; a stand-in clone that does not read `self` 442 bytes. Without the path remapping in build.sh the body is
equal but the panic location carries an 86-byte file name instead of 59 bytes, and the match is refused (observed while
building the packet; not part of controls.sh).

Reproduce
---------

    bash research/work-items/RE-006-node115-book-user-pretty/build.sh OUT
    python3 -B research/work-items/RE-006-node115-book-user-pretty/tools/packet.py research/work-items/RE-006-node115-book-user-pretty --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-006-node115-book-user-pretty/tools/packet.py research/work-items/RE-006-node115-book-user-pretty --check
    bash research/work-items/RE-006-node115-book-user-pretty/controls.sh SCRATCH

tools/ is copied unchanged from RE-006-node115-book-user-writers.
