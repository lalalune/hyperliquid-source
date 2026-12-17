# RE-004 · #3913 · Scheduled cancel request with its volume check

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](src/lib.rs) over the shared `node115-base` map and time code and the
published `indexmap` 2.10.0. Static only.

## Evidence

Change types: non-ui

Proof of change: two complete first-party FDEs from one generic function.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x5569580..0x5569c06` | 1,670 | 1,518/1,518 bytes outside 38 relocations equal, 1,546 raw equal |
| `0x5569c10..0x556a296` | 1,670 | 1,518/1,518 bytes outside 38 relocations equal, 1,546 raw equal |

Every relocation is bound to its linked destination, and the three referenced
constants are compared by value. Two builds gave the same bodies, and every
one-bit change to either target body failed. [records.json](records.json) has the
target bodies, digests and bindings; the `.hex` files are the Rust bodies after
ThinLTO and before linking.

## Observations

The two bodies differ only in the offsets of the perp list (+0x7c8, +0x1338) and
of the schedule map (+0x3fa8, +0x4b18). The arguments are the state, an address
and an optional time in milliseconds. Each body has two direct callers; the
verifier checks 0x532fdcf and 0x532fd1f.

1. The user's scaled and raw volumes are summed over all perp venues and the spot
   map. The additions saturate and report. A scaled sum below 100,000,000 returns
   tag 0x11d with the sum divided by 100, also when the time is absent.
2. An absent time clears the stored deadline, if there is an entry, and succeeds.
3. A time outside the calendar returns tag 0x89.
4. A time at or before the state clock plus five seconds returns 0x11b. A sum past
   the calendar end is replaced by the last representable time.
5. The entry is created if needed. A counter above 9 returns 0x11c; otherwise the
   deadline is stored and the tag is 0x1a2.

This is the order already described for the separate request core 0x2c2cb40 in
[its packet](../RE-010-node115-schedule-cancel-source/README.md). That body calls
the volume fold; here the fold is inlined. No match of 0x2c2cb40 is claimed.

## Inference and limits

- The state clock and deadline are the ordered `Sample` type from the
  [cadence gate](../RE-012-node115-utc-cadence-order/README.md). A plain
  `NaiveDateTime` compiled to different deadline code in every form tried.
- The deadline check and store are a separate function. With them in the caller,
  the address is copied once more at entry.
- The millisecond conversion repeats `node115_base::time::from_unix_millis`.
  Calling the shared function instead left a difference in that block.
- Tags not listed above are unknown. `First` and `Last` only fix the tag range, so
  that success is 0x1a2.
- The volume row layout, the `#[inline]` key hash and the second map user `remove`
  are the conditions of the [user-list fold](../RE-004-node115-user-slice-volume/README.md).
  They, sixteen units and ThinLTO are reproduction conditions and do not describe
  the original build.
- Callees belong to other packets. They are relocations here, and our copies are
  not claimed to match them. First-party Locations are compared in the target only;
  our local ones name this source file. Names are inferred. No component gate
  changes.

## Reproduce

Cargo needs the locked packages in its cache. The rebuilt program is not run.

```
python3 research/work-items/RE-004-node115-schedule-request/verify.py
cargo +1.95.0 test --locked --manifest-path research/work-items/RE-004-node115-schedule-request/Cargo.toml
python3 -m unittest tests.test_schedule_request_115
```
