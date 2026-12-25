# RE-012 #11361 · Positional Exchange in the MessagePack checkpoint reader

**The selected 59-element array preserves both status clocks.** On success,
zero-based slot 16 supplies the entire decoded `post_only_until_time` at
Exchange `[+0x2774,+0x2780)`. Slot 0 preserves the Locus result, including
height at `+0x28`, current time at `+0x60` and previous time at `+0x6c`.
An omitted deadline fails. The separate `post_only_until_height` at slot
17 goes to `+0x2708`.

Component `abci`, offline Info API projection. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b796ac147b2f6bf74a207912dc972869861e0ea7`, following
`2cc1c88305376be1866d2e250582178a9de8736b`.
[Exchange forms](../RE-012-i11358-state-file-exchange-forms/README.md)
stopped at the first child. [Absent fields](../RE-012-i11358-state-file-absent-fields/README.md)
identified length operands. [Status checkpoint](../RE-012-node115-i11361-status-checkpoint/README.md)
traced the map result to compact `+0x4294` and
[status Context](../RE-012-node115-i11361-status-context/README.md)
retained the map-only Exchange guard. This packet connects the inline array
reads to the shared Exchange result.

## Reproduce offline

From the repository root on Linux with Python 3.14.10 and Capstone 5.0.7
(the version line is part of the log), run the following commands.

```sh
set -eo pipefail
p=research/work-items/RE-012-node115-i11361-positional-exchange
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
```

[Verifier](verify.py) and [actual offline output](offline.log). The verifier
authenticates the ELF, reuses the repository section and CIE parsers, looks
up selected unwind rows by binary search, and checks the corresponding
PC-relative FDE starts and ranges. It decodes from FDE starts. The log
records 58 FDEs including boundary-only callees, selected bytes in Intel
syntax, table entries, relocations, field order, copy arguments and controls.
Addresses are linked ELF VAs. Ends are exclusive. Stack offsets are local
to each frame. RIP-relative arguments are displayed as target VAs with
original instruction bytes alongside.

## Observed selector and count

* Root FDE `[0x3266520,0x3267997)` calls `0x32caf70` at `0x3266b02`
  and `0x3266e6b`, both with EDX zero and output at `rsp+0xa8`. Both
  test for error 2 and copy `0x27a8` bytes on their selected successes.
* Exchange FDE `[0x32caf70,0x32d0916)` takes a fresh marker at
  `0x32cafc2`. Fixarrays use the low nibble at `0x32cb005`. Table
  `0x720c44` sends `dc/dd` to `0x32cb3b7/0x32cb369` for big-endian
  16/32-bit lengths. Both reach `0x32cb144` with EDX = N. Short length
  headers take `0x32cb3f6` (tag 1). Exhausting depth by decrement
  reaches `0x32cb7fd` (tag 8). The bin route with DL zero calls the
  different byte visitor `0x2fe66b0` at `0x32cb73a`. Maps instead call
  `0x2fd7260` at `0x32cb0dc`. No JSON visitor enters this trace.
* The array saves the return destination at `rsp+0xf8`, N at `+0xe0`,
  and cursor and remaining count at `+0x50/+0x58`. The verifier follows
  one all-present path through jumps, counting 16 caller decrements
  and 43 helper decrements. It checks the cursor argument and the
  remaining-count expression N−k at each call. The three calls to
  `0x30410d0` are at `0x32cd290` (15), `0x32cd2dd` (16) and
  `0x32cf226` (45). Code address order alone would misorder the stores.

| Declared count, assuming earlier children succeed | Target edge |
| --- | --- |
| 0 | `0x32cb179 → 0x32cb9ad` reports invalid length 0. |
| 15, 16, 17 | `0x32cd2ba → 0x32cde1b`, `0x32cd307 → 0x32cde40`, `0x32cd34c → 0x32cde65` pass 15, 16, 17 respectively to `0x2f7fe90`. |
| 56 | `0x32cfc76 → 0x32cfd7b` reports 56. |
| 57 | Exhausted helper `0x30432a0` returns the high-bit sentinel. `0x32cfd70` calls the slot 57 default via `0x64e27c8 → 0x3c31160`, then tries slot 58. |
| 57 or 58 at the last pull | `0x3044399` returns 2 on exhaustion. `0x32cfec9 → 0x32d04a3` reports 58. |
| 59 | Zero remaining at `0x32ccb1c` takes `0x32ccb22 → 0x32ccb5e`. Header examples are `dc 00 3b` and `dd 00 00 00 3b`. |
| Above 59 | `0x32ccb24..0x32ccb5e` subtracts remaining from N, writes error 2 with tag 4 and consumed count 59, calls `0x3007980` on the staged value and joins the return at `0x32ccb79`. |

The length formatter uses `0x6464800 → 0x457700`, “struct Exchange with
59 elements”. Together with the prior absent-field inventory, the required
last field rules out shorter success even with earlier defaults. Count 17
can supply the deadline but still fails on the next field.

## Observed transfers

**Deadline.** The name matcher compares the 16+4 bytes at
`0x450cd0/0x455380` and returns 16 at `0x3bdbdc7`. Map table
`0x655820[16]` selects `0x2fd7f0b`. Its call at `0x2fd7f30` and the
array helper call at `0x30410f8` both pass `Time` to `0x2f6fa30`.
The selected text parse returns through `0x2f6ffc8 → 0x2f6fb86`.
On tag 9 the helper moves payload bytes 0–7 and 8–11 from
`rsp+0x34/+0x3c` to output `+4/+0xc`. The caller then splits them as
4+8. No conversion or rounding intervenes.

| Lane | Array read → saved → aggregate | Named result |
| --- | --- | --- |
| Date word | `+0x109c → +0x108 → +0x67d4` at `0x32cca5e` | `0x2fe4ea3` writes `+0x2774` |
| Seconds and nanos | `+0x10a0 → +0x2d8 → +0x67d8` at `0x32cca6d` | `0x2fe4eb1` writes `+0x2778` |
| Slot 17 height | `+0x10a8 → +0x2d0 → +0x6768` at `0x32cc9b1` | `0x2fe4e15` writes `+0x2708` |

Subtract `0x4060` from the array aggregate positions. Slot 17 uses
`0x3043ef0` and the shared unsigned reader via `0x64e2580 → 0x348e980`.
The immediately adjacent Time ranges begin at `+0x2768` and `+0x2780`.

Exhaustion at `0x3041128` produces tag 9 with zero date. Slot 16 rejects
that sentinel at `0x32cd307`. A non-9 decoder tag instead leaves at
`0x32cd2f1 → 0x32cd3dd`. Both selected cleanup routes return 2 via
`0x32cb801`. Explicit nil reaches the ordinary decoder when an element
exists. Its invalid-unit outcome comes from the prior
[Time records](../RE-012-i11358-state-file-times/records.tsv), row
16 with value `c0`. The named zero-date check at `0x2fddec6` reaches
the missing-field formatter at `0x2fddf94`.

**Locus.** Calls `0x32cb193` and `0x2fd78dc` share child `0x332c430`
with EDX zero. For the array, a first word other than 2 selects
`0x32cb457`. The first `0x28` bytes stage separately at `+0x7230`.
The shifts and ORs after `0x32d043b` reassemble the split qwords,
and `0x32cc231..0x32cc256` writes that prefix. The remaining
`0xb78` bytes travel from `+0x10c0` to `+0x7258` at `0x32cb46f`,
then to `+0xcb58` at `0x32cff23`. The `0x10c0` copy at `0x32cbe93`
starts there and lands at `+0x4088`, exactly `+0x28` into the aggregate.
The success copies at `0x32ccb73/0x32ccba2` take all `0x27a8` bytes via
`+0x97f8` to the saved caller destination. The named wrapper uses the
same relative positions via `0x32cb236/0x32cb7ac/0x32cb870`.

## Interpretation and limits

This supports projecting the array with the existing field indices and
Time decoder after successful framing. The Locus offsets use the existing
[height](../RE-017-node115-checkpoint-round-source/README.md) and
[clock](../RE-009-node115-positional-context-clock-pair/README.md)
identities. The proof starts at the Locus return. Its internal layouts
and accepted encodings remain a separate question.

The verifier follows selected branches assuming ordinary child returns,
ABI-preserved registers, nonaliasing buffers and normal `memcpy` binding.
It checks explicit stack stores and copy destinations across the reported
live intervals. Opaque callees, other success paths, cleanup side effects
and complete child validation remain open. All 32 in-memory operand
mutations were rejected, including a later unrelated store redirected to
`+0x67de` inside the saved nanos.

## In-process integration for #11361

The [Locus evidence](../RE-012-node115-i11361-positional-locus/README.md)
confirms the corresponding inner record. The two wire paths supply the same
fields to `StateFile::exchange_status_clocks`. This change removes its two
map-only checks. The framing reader retains its own count, required-field
and duplicate-key rules. The projection still requires a decoded height,
current time, deadline, and an empty trailing slice. The bridge checks the
snapshot's chain and height before publishing either clock.

[Integration output](integration.log) records the old rejection and the
updated tests. The test re-encodes one synthetic named checkpoint, with
opaque placeholders for unrelated fields. It covers a named or 59-slot
Exchange, named or 15/16-slot Locus, and both Context forms. All 12
combinations check a deadline one nanosecond ahead, at equality and in
the past. The clock adjacent to the current time is distinct. Controls
include missing slot 16, short and long records, invalid timestamps,
wrong chain and height, all proper prefixes of the full array fixture,
and an appended byte. Rejection leaves the established reply intact.
The long-record and trailing-byte tests cover the local framing policy.

Run from the checkout root with the native dependencies for hl-node.
Use Rust 1.95.0 and locally cached packages.

```sh
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test exchange_status_checkpoint
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test state_file --test state_file_forms --test state_times
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml --test exchange_status_clocks
```

No captured execution, real checkpoint, full state restore, live HTTP
deadline synchronization, new byte-window credit or gate change.
