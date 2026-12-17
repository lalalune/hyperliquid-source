# RE-001 node #115: per-key latency check

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The probe emits a 1,194-byte function equal to the complete FDE `0x5a30130..0x5a305da` in every byte
outside 21 relocation fields. Two separate builds give the same body. The body is relocation-qualified: its operands
are resolved, not placed. Neither side has an exception table.

## What the body does

The caller passes three references (a map, a reloadable file value and the current time) and a 20-byte key. The body
returns nothing, or the key with one of three reasons:

| Tag | Reason | Payload |
| ---: | --- | --- |
| 0 | the map has no row for the key | none |
| 1 | the row's time at +88 is more than 180 seconds old | age in seconds |
| 2 | the average is above the file's limit, and the flag byte after the limit is zero | average |
| 3 | no fault (`None`) | none |

- The average is the [matched lookup](../RE-001-node115-foundation-ema-lookup/README.md): tracker quotient, with
  negative and non-finite values replaced by zero. It is tested before the age.
- The limit and the flag are read through `FileModTimeTracker::value`. Each read reports a failed last load
  (`file_mod_time_tracker.rs:62:13`), so one check can report twice.
- Both comparisons are strict.

`latency_fault` in [`guards/latency.rs`](../../../src/node115-base/src/guards/latency.rs) implements this decision
without the map and the report.

## What the source says beyond the disassembly

Each of these was needed for equality in this probe. They fit the node but do not prove its source.

- The age comparison goes through `partial_cmp`. A seconds newtype with derived `PartialOrd` gives the exact block
  order. A plain `f64` comparison has the same length but places the stale arm elsewhere.
- The flag compares like a two-variant enum. A `bool` field compiles to another test (`cmp 1` instead of `cmp 0`).
- The whole seconds and the nanoseconds are both read before either is converted to a float.

## Operands

All 21 fields are checked by `rebuild.py`. Functions must be the pinned address, and slots must hold the pinned import
or function. Text and float constants are compared as bytes. The two locations must be `ema_tracker.rs:58:13` and
`file_mod_time_tracker.rs:62:13`. The binary search, the time difference and `LimitedDisplay` have registered windows.
The critical-message function `0x150b310` is only a stand-in here: its arguments are modelled, its body is not.

## Unknowns

All type and field names are inferred, including "latency". The meaning of the flag is unknown beyond turning off the
average test. Row and file fields that the body does not read are layout stand-ins. The caller is not matched.
This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-foundation-latency-status/rebuild.py --build /tmp/latency-status
python3 -B research/work-items/RE-001-node115-foundation-latency-status/rebuild.py
python3 -B -m unittest tests.test_node115_foundation_latency_status
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test latency_fault
```

The first command compiles with Rust 1.95.0 and fails if the stored body changes. Nothing from the node is executed.
