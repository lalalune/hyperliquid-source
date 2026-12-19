# RE-011 #3917: Bridge2 `dvp` MessagePack bytes from the #115 writer 0x413b940

- Component ID: `bridge` (issue #3917; behavior of a Bridge2 state member that had no Rust encoder)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `5de5e7f0fb` (origin/main); no reference source copied
- Claim status: interpreted behavior (the target bytes run by `tools/x86_115.py`); a Rust encoder
  compared byte for byte with every interpreted row; one layout correction (below)
- Scope included: the sequence writer `0x413b940` and everything it reaches (28 FDEs, `functions.tsv`):
  the tuple writer `0x41abee0`, the Time element writer `0x41cfae0` and its `collect_str` body
  `0x41b0a80` with chrono's date and time Debug and core::fmt, the event id writer `0x44d3300`,
  rmp header, integer and string writers, the tuple end `0x41d3f60`, the sequence end `0x41acea0`,
  RawVec growth `0x43bd910`/`0x43bd550`.
- Scope excluded: the allocator (`malloc`, `realloc`, `sdallocx` served by Python, which checks
  every free against a live block of that size) and libc `memcpy`/`memmove`/`memset`; counts above
  `u32::MAX` (`0x413ba01` takes an owned-buffer path, not run here); bytes of the other 14 Bridge2
  members; when and by whom `dvp` records are appended (other packets: RE-009-i3929 dvp series).
  No byte-window or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-dvp-rmp/verify.py          # compare
python3 research/work-items/RE-011-i3917-bridge-dvp-rmp/verify.py --write  # regenerate
cd src/bridge && CARGO_TARGET_DIR=../../work/target-bridge \
  cargo +1.95.0 test --offline --locked --test dvp_rmp_emulated --test state_machine
```

Python 3 standard library and the repo's `tools/x86_115.py`; about 50 s. Rust 1.95.0, offline,
locked. Static only: the node is not executed, no network, no keys. `offline.log` holds the
outputs, the target byte-patch controls and four Rust mutation runs.

## Evidence

Join (checked by `verify.py` from ELF bytes): in the state serializer `0x44d2370`, `0x44d2574` loads
`0x7d0a0a` (`dvp`, length 3 at `0x44d257b`) for the key writer `0x41c6110`; `0x44d2592`
`lea 0x60(%r14),%rdx` (`49 8d 56 60`) and `0x44d259c` `call 0x413b940`. So `dvp` is state +0x60.

Observations from the code and the interpretation:

1. `0x413b940(rdi=result, rsi=serializer, rdx=deque)` reads the deque as `cap +0, ptr +8, head
   +0x10, len +0x18`. With `len <= u32::MAX` it writes the array header through `0x3d50270`;
   otherwise (`0x413ba01`) it allocates a 128-byte buffer (not run here).
2. It walks the slice from the normalised head (`0x413b96d` `cmovae`) to the end of storage, then
   the wrapped slice from the buffer start, 0x50 bytes per record (`0x413baa3`, `0x413bafd`), so
   records are written in logical deque order.
3. Each record goes through `0x41abee0`: a two-element tuple (header `0x92` in both serializer
   modes), the time at record +0 and the event id at record +0x10 (`0x41ac05d` `add $0x10`). With
   bytes mode 2 (`cmpb $2, 0xc(serializer)`) the tuple first buffers, then flushes the same header
   as soon as the time is not a byte; all 142 rows give the same bytes in modes 0, 1 and 2.
4. The time (12 bytes: chrono 0.4.38 packed date, seconds of day, fraction) is one string:
   `0x41b0a80` calls the date Debug (slot `0x64e1158`), `write_char('T')` (`0x41b0af1`), the time
   Debug (slot `0x64e1160`), then the rmp string writer. Observed text: `YYYY-MM-DD` for years
   0..=9999, otherwise a sign and at least four digits (`+10000`, `-0001`, `-262000`); `HH:MM:SS`;
   a fraction of at least 10^9 shows second 60 (leap second); a fraction is omitted when zero,
   else 3, 6 or 9 digits (milli-, micro-, nanosecond multiples).
Related: `RE-011-i3917-bridge-dvp-element` (landed in parallel) matches the bytes of `0x41abee0`
outside relocations against a probe build of `VecDeque<(NaiveDateTime, EthEventId)>`; this packet adds
the behavior of the whole member writer and the crate encoder. Its probe names tags 4 and 5
`RequestedValidatorSetUpdate`/`FinalizedValidatorSetUpdate`; the interpreted bytes here write tag 4 as
`FinalizedValidatorSetUpdate` and tag 5 as `RequestedValidatorSetUpdateEvent` (rows `single-4`, `single-5`).

5. The event id writer `0x44d3300` writes `b, t, e, i, h` (map `0x85` with keys when the
   struct-map flag `+0xb` is 1, array `0x95` otherwise), the same as `EthEventId::encode_msgpack`.

Example (`single-1`, named): `91 92 bd "2024-02-29T23:59:59.999999999" 85 a1"b" cd1235 a1"t"
ce60000001 a1"e" b5"InvalidatedWithdrawal" a1"i" 01 a1"h" d942 "0x2530…7a"`.

Table (`oracle.tsv`, 142 rows): 12 empty deques (one with a dangling head), 52 single-record rows (26 records, both modes) over
13 times (1970 epoch, leap days, three leap seconds, years 0, 9999, 10000, -1, -262000, 262000,
every fraction form) and 11 integer widths (0 to u64::MAX for `b`, `t`, `i`), all six event kinds,
and 78 multi-record deques over 13 (cap, head, len) shapes, 2 to 20 records, wrapped and
unwrapped, fixarray and `0xdc` array-16 headers, each in both modes and bytes modes 0/1/2.
Unused storage slots are filled with `0xcc`, which is not a valid event tag, so a read of a wrong
slot stops the run.

Target byte-patch controls (`controls.tsv`), each changes or stops rows: record stride
`0x413baa6` (48 of 130 nonempty rows stop), wrapped-slice stride `0x413bb00` (48), head
normalisation `0x413b96f` `cmovae` -> `cmovb` (130), event offset `0x41ac060` +0x10 -> +0x18 (130),
separator `0x41b0af2` `T` -> space (130 changed).

## Implementation and comparison

`src/bridge/src/dvp.rs` (new, MIT): `time_text(&BridgeTime)` and
`encode_dvp_msgpack(&VecDeque<(BridgeTime, EthEventId)>, named, out)`, with the event id from the
existing `EthEventId::encode_msgpack`. `eth_event.rs` exposes its string writer inside the crate and
gains the array header writer.

`src/bridge/tests/dvp_rmp_emulated.rs`: all 142 rows byte-equal, both from a plain deque and from a
deque whose storage wraps; the date text agrees with the generator's calendar fields; controls:
physical storage order differs from the oracle on every wrapped multi-record row (at least 30),
the other serializer mode differs on every nonempty row, leap seconds print `:60`, headers are
`0x9n`/`0xdc`. Rust mutations (leap second kept at 59, no millisecond form, event always compact,
no `+` above 9999) each fail the comparison (`offline.log`).

Correction: `BRIDGE2_FIELD_OFFSETS` in `src/bridge/src/machine.rs` listed `dvp` at `0x1b8`, also
recorded in `RE-011-i3917-bridge2-state-machine-115/records.json`. The serializer passes +0x60
(above), and 0x60..0x80 is exactly the 4-word deque this writer reads. The table now says 0x60 and
`state_machine.rs` asserts it. The older packet is left unchanged as the record of the earlier
reading. What occupies +0x1b8 is not established here.

## Results and limitations

- 142/142 interpreted rows equal in Rust; 5/5 target controls and 4/4 Rust mutations detected.
- Not covered: the owned-buffer path for more than `u32::MAX` records, invalid chrono values (no
  #115 producer known; `time_text` returns `None` and the encoder refuses), the meaning of `dvp`
  and its append/prune rules, and `Bridge2State` still has no `dvp` member.
- No gate change requested.

Next question: model `dvs` (+0x180, writer `0x3c6f090`) and `dvpd` (f64 at +0x1c0) the same way,
then hold all 15 members on `Bridge2State` and compare the whole `0x44d2370` output.
