# RE-012 #11358: how #115 reads the seven guard fields of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_guards.rs`)
  and node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` fields 4, 5, 14, 20, 33 and 43 (`BucketGuard`) and 11
  (`ErrDurGuard`), what it stores, and the error it returns otherwise.
  Excluded: the sequence (array record) readers of `Exchange`, the
  `expected ...` text of errors, an Exchange field given twice, the
  rmp_serde depth budget, and byte identity of any function.

Follows [`RE-012-i11358-state-file-times`](../RE-012-i11358-state-file-times/README.md)
and reuses its one-entry-map harness. Static only: the target was not
executed. No #115 state file was used (a real one needs a paid dataset sync,
which is not authorized).

## Observed in the target

1. Jump table `0x655820` sends the seven fields to these arms:

   | Field | Arm | Reader | Stored at |
   | --- | --- | --- | --- |
   | 4 `funding_distribute_guard` | `0x2fd8308` | `0x2f413a0` | millis `rsp+0x70`, last `+0xd8` |
   | 5 `funding_update_guard` | `0x2fd8aed` | `0x2f413a0` | `+0x120`, `+0xf0` |
   | 14 `cancel_aggressive_orders_at_open_interest_cap_guard` | `0x2fd7ffc` | `0x2f413a0` | `+0x110`, `+0x4c8` |
   | 20 `book_empty_user_states_pruning_guard` | `0x2fd8a8d` | `0x2f413a0` | `+0x108`, `+0x4b0` |
   | 33 `begin_block_logic_guard` | `0x2fd805c` | `0x2f413a0` | `+0x100`, `+0x498` |
   | 43 `hip3_stale_mark_px_guard` | `0x2fd7ac9` | `0x2f413a0` | `+0xf8`, `+0x488` |
   | 11 `funding_err_dur_guard` | `0x2fd820d` | `0x32a9920` | flag `+0x58` = 1, 32 bytes at `+0x2b80` |

   The six `BucketGuard` arms test the millis qword for zero as their
   duplicate check, pass the newtype name `BucketGuard` (`0x7d9eb4`, 11
   bytes) and read Ok tag 9 at `rsp+0xb38`. `0x32a9920` returns a dword
   discriminant there (0 Ok, 1 Err, `cmpl $0x1` at `0x2fd8251`) and calls
   the Duration helper `0x46f3cb0` (`0x32a9ab1`, `0x32aa0c1`) and the Time
   reader `0x2f6fa30` (`0x32a9f8c`, `0x32aa7fe`).
2. Inner names: `last_bucket`, `bucket_millis` (`0x793f80`, matcher
   `0x2fac1c0`); `err_duration`, `first_err_time`, `last_err_time`
   (`0x794301`). Errors `missing field` (`0x4325c4`) and `duplicate field`
   (`0x43351a`) name them.
3. Interpreting `0x2fd7260` on 400 encodings for each field (2,800 runs: the
   65 encodings of the scalars packet, 243 `BucketGuard` shapes, 92
   `ErrDurGuard` shapes) gives the same outcomes for all six `BucketGuard`
   fields (87 accepted each) and 27 accepted for field 11.
   - Struct forms: a map, an array, or a bin whose bytes are read as a
     sequence of u8 elements. Every other value is `invalid type` (str after
     its body is read, ext as `newtype_struct`), `c1` is tag 2.
   - Map keys: str or bin bytes equal to a name, or an unsigned integer
     (fixint, `cc`..`cf`) used as the field index; any other name or index is
     ignored and its value skipped (the skip reads the whole value; `c1` fails
     it). A signed integer key (`d0`..`d3`, negative fixint), float, bool,
     nil, array, map or ext key is `invalid type`. A key met twice is
     `duplicate field` before its value is read. After the map:
     `missing field last_bucket`, then `bucket_millis`; for ErrDurGuard only
     `err_duration` is required, an absent time is `None`.
   - Arrays: fields in order; too few elements is `invalid length n` (also
     for the two optional times); more is rmp_serde tag 4 with the arity
     (2 or 3) and the extra elements are not read. A bin with extra bytes is
     accepted.
   - `last_bucket`: the scalars packet's unsigned rule (negative is
     `invalid value` Signed, other scalars `invalid type`, str/bin/array/
     map/ext tag 2). `bucket_millis`: the same and then not zero:
     `invalid value` with Unsigned(0), or Signed(0) for `d000`.
   - `err_duration`: the scalars packet's Duration rule (any integer as f64,
     f32 widened; NaN, infinities and negative values other than -0.0 are
     `invalid Duration`). The stored qword is the f64.
   - `first_err_time`, `last_err_time`: nil is `None` (date dword 0);
     otherwise the Time reader of the times packet, with its parse kinds,
     UTF-8 and framing errors. A bin byte read as a time is `invalid type`
     Unsigned.
   - Cut-short data: no marker is tag 0, a cut length field or scalar tag 1
     with the io const statics, a cut str/bin body (key, str or bin value)
     io `UnexpectedEof` in the Simple representation.

## Inferred

- `BucketGuard` is a newtype over a struct `{ last_bucket: u64,
  bucket_millis: NonZeroU64 }` and `ErrDurGuard` a struct `{ err_duration:
  Duration (f64 seconds), first_err_time: Option<Time>, last_err_time:
  Option<Time> }` with serde-derived visitors. The reconstructed
  `node115_base::bucket_guard::BucketGuard` (`bucket_millis: u64`) was not
  changed; whether its in-memory field is non-zero typed is not established
  here.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence readers, the
depth budget of skipped nested values, and the other Exchange child codecs.

## Implementation

- `node115_abci::state::state_guards`: `decode_bucket_guard`,
  `decode_err_dur_guard`, `read_guards` and `GuardError`, which prints as the
  `detail` codes of `records.tsv`. It reuses the cursor and the unsigned,
  number and Duration rules of `state_scalars` (now `pub(super)`, plus
  `map_len`/`ext_len`) and `decode_time` of `state_times`. No new
  dependency, no lockfile change.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `guards=N/7` or `guards=refused:<field>:<code>`. It still exits 4.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the seven
  jump-table entries and arm bytes (presence slot, `BucketGuard` name and
  length, reader call), the four calls of `0x32a9920`, the inner names and
  the error templates; reruns all 2,800 interpretations and requires
  [records.tsv](records.tsv) to equal them. Five controls are each caught:
  the field-4 arm's Ok tag compare 9 -> 8, the key `funding_update_guarD`,
  the first name byte of `last_bucket` in matcher `0x2fac1c0` changed
  (`l` -> `m`), `setns` -> `sets` in the Duration helper for field 11, and an
  edited records row.
- Interpreter change in [`emulate.py`](emulate.py): the ErrDurGuard reader
  is marked so the base harness does not test its result for tag 9 after it
  returns; the reader's own Ok/Err branch decides. Everything else is the
  times harness.
- Test results: `src/node115-abci/tests/state_guards.rs` (4 tests: all 2,800
  records, a mutated-expectation control, focused cases, a whole named state
  file) and `src/hl-node/tests/abci_state_file.rs` (7 tests, one new). Three
  source mutations of `state_guards.rs` (extra bin bytes refused, no
  duplicate check, zero millis accepted) each fail the record test. The
  scalars and times packets still re-derive. See [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-guards
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_guards --test state_scalars --test state_times
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change. Next
question: the remaining Exchange child codecs (gas auctions 28-30, the
trackers) or the Exchange sequence reader `0x2fe66b0`.
