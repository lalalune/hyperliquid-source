RE-012 / 3921: spot event record constructor 0x2f145c0 (component assets)
=========================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete FDE 0x2f145c0..0x2f14856 (662 B) matches a rebuilt function outside its 11
  relocation fields (44 bytes): 0 other differences, 618 raw-equal bytes. The five local constants it
  references are compared by content: the 2048-byte powers-of-ten table 0x7cab68, the two u64-to-f64
  masks 0x451210 / 0x450170, and the two panic Locations (line, column and path tail). Newly registered,
  component assets. Static analysis only; offline.log holds the commands and outputs.
- Found by worker info-api-p01 (the function is on its part list by address proximity). Owner: the
  owners table (RE-001-node115-function-owners) names component:assets by its inlined Locations, and
  RE-015-node115-info-api-p01-owners batch 3 shows it is reached only through GOT slot 0x64e8bc0, used by
  the assets per-user spot event writer 0x51fbf70.
- No progress gate is requested.

Observed
--------

- Arguments: result pointer (0x120-byte record), &chrono NaiveDateTime, a pair index, an Option<f64>
  (tag in rcx, value in xmm0), a u64 amount (r8), a u64 (r9) and, on the stack, a metadata pointer with
  a 32-byte pair Vec at +0x8/+0x10 and a 0x158-byte token Vec at +0x20/+0x28 (szDecimals byte at +0x49).
- Bounds-checked pair lookup (panic Location l1/src/spot_meta.rs:590:25), then the pair's first word is
  read, the GOT callee 0x45274c0 (via slot 0x64e8bc8) builds a String from (index, metadata), and the
  token is fetched with get().unwrap() (Location l1/src/spot_meta.rs:119:33).
- The amount is divided by POW10[szDecimals]; the timestamp is chrono's timestamp_millis clamped at 0;
  the GOT callee 0x45295b0 (slot 0x64e8bd0, a jump table over a kind byte that returns Strings such as
  "Settlement") is called with kind byte 7, an undefined second byte, and (1, 0).
- The record gets the two Strings, the Option value or 0.0, the quotient twice, the timestamp, the r9
  value, constant flags (0xe0 = 1, 0xe1 = 1) and None / zero in the remaining fields.

Inferred (source shape that reproduces the bytes)
-------------------------------------------------

- The model is harness/src/spot_meta.rs. Types and names other than the observed offsets are stand-ins:
  Pair, Token and Meta are repr(C) layouts; Kind is an enum whose variant 7 has no payload and whose
  other variants carry a bool (so it is passed as two bytes); kind_name takes Option<u64> = Some(0).
- The zero and None fields come from #[derive(Default)] and ..Default::default(); listing them
  explicitly orders the instructions differently (the Option select is then hoisted above the
  division). The Option is unwrapped (unwrap_or(0.0)) after the division is computed.
- Field stores follow declaration order; the field list reproduces the observed offsets.
- 0x2f14860 (not registered here) reads a record through rsi at the same offsets (+0 tag with an f64
  at +8, a byte at +0x11c with value 2 as one case, 20 bytes at +0x108, a String at +0x38..+0x50) and is
  probably the consumer of this record (not proven). Following it, the model declares +0 as
  Option<f64>; the store bytes are the same either way. Other unwritten fields are typed only by size.
- The model source is placed at src/spot_meta.rs with blank-line padding so that rustc emits the two
  panic Locations with the observed line and column; the file name and positions are taken from node
  115 data, the surrounding source is not known.
- Build devices (same recipe as RE-012-i3921-borrow-lend-reply-2f0eeb0): rlib with 8 codegen units,
  executable thin-LTO link with tikv-jemallocator (so dealloc is the sdallocx GOT call), callees as
  unresolved extern "Rust" symbols (GOT calls), chrono 0.4.38 and jemalloc from repository vendor paths.

Reproduce
---------

    python3 research/work-items/RE-012-i3921-spot-event-record-2f145c0/verify.py --self-test
    python3 research/work-items/RE-012-i3921-spot-event-record-2f145c0/verify.py --rebuild --self-test

rebuild_match.py is the copy in RE-012-i3921-borrow-lend-reply-2f0eeb0 with one change: a label in a
mergeable string section (SHF_STRINGS, the panic Location file path) is read to the section end, so
the path can be cut by the Location's length; before, only one byte was read and both Locations failed.
