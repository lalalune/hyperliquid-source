# RE-012 #11358: how #115 reads the three Time fields of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_times.rs`)
  and node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` fields 15 `last_hlp_cancel_time`, 16 `post_only_until_time`
  and 45 `lvt`, what it stores, and the error it returns otherwise.
  Excluded: the sequence (array record) readers, the `expected ...` text of
  `invalid type` errors, a field given twice, and byte identity of any
  function.

Follows [`RE-012-i11358-state-file-scalars`](../RE-012-i11358-state-file-scalars/README.md)
and reuses its one-entry-map harness. Static only: the target was not
executed. No #115 state file was used (a real one needs a paid dataset sync,
which is not authorized).

## Observed in the target

1. Jump table `0x655820` sends the three fields to arms `0x2fd86a0` (15),
   `0x2fd7f0b` (16) and `0x2fd9045` (45). Each tests its date slot for a
   duplicate, then calls the newtype reader `0x2f6fa30` with `rdx` = the
   name `Time` (`0x459f78`, `rcx` = 4) and `rdi` = `rsp+0xb38`. On tag 9 it
   stores the dword at `+0xb3c` (packed date) and the qword at `+0xb40`
   (seconds of day, nanoseconds):

   | Field | Arm | Date dword | Seconds/nanoseconds qword |
   | --- | --- | --- | --- |
   | 15 `last_hlp_cancel_time` | `0x2fd86a0` | `rsp+0xc4` | `rsp+0x4c0` |
   | 16 `post_only_until_time` | `0x2fd7f0b` | `rsp+0xc0` | `rsp+0x4b8` |
   | 45 `lvt` | `0x2fd9045` | `rsp+0xec` | `rsp+0x280` |

   There is no nil arm: none of the three is an `Option`.
2. A str value (`a0..bf`, `d9`, `da`, `db`) is checked as UTF-8 (slot
   `0x64dfca8`) and parsed by `0x472e750` -> `0x1620be0` with the 18 format
   items at `0x6405668` (year, space, `-`, month, space, `-`, day, space,
   `T`, hour, space, `:`, minute, space, `:`, second, fraction, space; the
   five literal texts are read through their relocations). A parse error
   reaches `0x30464c0` with its kind in `sil`; jump table `0x660144` picks the
   message (kind 0 `input is out of range`, 1 `no possible date and time
   matching input`, 2 `input is not enough for unique date and time`, 3
   `input contains invalid characters`, 4 `premature end of input`, 5
   `trailing input`, 6 `bad or unsupported format string`) and the result is
   rmp_serde error tag 6.
3. Interpreting `0x2fd7260` on 191 encodings for each field (573 runs: the
   65 encodings of the scalars packet, 43 framing cases, 83 texts) gives the
   same outcomes for all three fields. Per field: 34 accepted, 20
   out-of-range, 18 too-short, 14 invalid, 6 trailing-input, 4 UTF-8, 69
   invalid-type, 24 cut-short, 1 no marker, 1 reserved marker.
   - Accepted texts: whitespace (Unicode, e.g. U+3000 and U+00A0) is
     skipped before every number and around each separator and at both
     ends; month, day, hour, minute and second take one or two digits; the
     year takes up to four digits, or any number after `+` or `-`; `T` is
     upper case only; the fraction is `.` and one or more digits, the first
     nine kept and the rest skipped. Second 60 is stored as second 59 with
     1,000,000,000 added to the nanoseconds (`23:59:60.999999999` stores
     86399 and 1999999999), also at `00:00:60`.
   - Range checks while scanning: a year outside i32, a month outside 1..12,
     a day outside 1..31, an hour above 23, a minute above 59 or a second
     above 60 is out of range at once (`2024-13-01T00:00` and `+2147483648`
     are out of range although cut short). Only after the whole text is
     read: the day of the month (`2023-02-29`, `2024-04-31`) and the year
     range -262143..262142 (`+262143-01-01T00:00:00` out of range,
     `+262143` alone too short).
   - Stored date: the packed dword `year << 13 | ordinal << 4 | flags`
     (`2024-01-02` = `0x00fd0026`, `-0001-12-31` = `0xfffff6db`,
     `0-1-1` = `0x00000014`).
   - Framing: a str or bin body past the end is io `UnexpectedEof` in the
     Simple representation (`0x2500000003`, built at `0x2f6ff79`), not the
     `failed to fill whole buffer` statics used for cut-short length fields;
     an invalid UTF-8 body is rmp_serde tag 7 with the `Utf8Error`
     (`valid_up_to`, `error_len`), after the discarded `invalid type: bytes`
     error of `visit_bytes` (`0x45b51c0`) is dropped (`0x30273d0`). bin is
     `invalid type: bytes`, arrays `seq`, maps `map`, ext `newtype_struct`
     (after their length fields are read), other scalars as in the scalars
     packet, `c1` is tag 2.

## Inferred

- The format items and messages are those of chrono's `NaiveDateTime`
  `FromStr` and `ParseErrorKind` (the binary carries
  `z_vendor/chrono/src/format/parse.rs`), so `Time` is a newtype over a
  `NaiveDateTime` read from its text. The chrono version is not identified.
- Kinds 1, 2 and 6 were not produced by any vector and appear unreachable
  through these items (every field is always set once).

## Not recovered

The sequence readers' handling of these fields, the `expected ...` text of
the `invalid type` errors, and the other Exchange child codecs.

## Implementation

- `node115_abci::state::state_times`: `parse_time` (the scanner and range
  rules above, independently written), `decode_time` (MessagePack framing),
  `read_times` and `ParseKind`/`TimeError`, which print as the `detail`
  codes of `records.tsv`. The packed date comes from
  `node115-time-producer::from_ce_day`, re-exported by
  `node115-checkpoint-clock-text` as `time_producer` (no new dependency
  edge, so no lockfile changes). `state_scalars` exposes its cursor to the
  module and gains `Unexpected::Seq`.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `times=N/3` or `times=refused:<field>:<code>`. It still exits 4.
- The RE-017 checkpoint clock parser `parse_checkpoint_clock` (same reader
  `0x2f6fa30` for the checkpoint Context) agrees with #115 on all 88 UTF-8
  str records of field 15: acceptance and stored values.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the
  three jump-table entries and their arm bytes (duplicate test, `Time` name,
  call to `0x2f6fa30`), the five literal format items, and the seven
  message entries of `0x660144`; reruns all 573 interpretations and requires
  [records.tsv](records.tsv) to equal them. Four controls are each caught:
  the Ok tag compare at `0x2fd86d2` changed 9 -> 8, the key
  `post_only_until_timE` (no arm runs), the literal-mismatch branch
  `0x1620caa` replaced by nops (`2024/01/01T...` would be accepted), and an
  edited records row.
- Interpreter additions in [`emulate.py`](emulate.py): relative relocations
  entered in the static overlay (the format items hold relocated pointers),
  `0x30464c0` stubbed to record the kind, and the error drop `0x30273d0`
  stubbed as a no-op; everything else is the scalars harness.
- Test results: `src/node115-abci/tests/state_times.rs` (5 tests: all 573
  records, agreement of `parse_checkpoint_clock`, a mutated-expectation
  control, scan-time range checks, a whole named state file) and
  `src/hl-node/tests/abci_state_file.rs` (6 tests, one new). Three source
  mutations of `state_times.rs` (month range 0..12, no leap-second carry,
  str8 length read as two bytes) each fail the record test. See
  [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-times
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_times --test state_scalars
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change. Next
question: guard and limit records (fields 4, 5, 11, 14, 20, 33, 43) reusing
lane i11359's Locus readers, or the sequence reader `0x2fe66b0`.
