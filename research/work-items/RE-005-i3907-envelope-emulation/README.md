# RE-005 #3907: four sized encoders of #115 run whole, with the timestamp encoders on a calendar grid

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `83abd07ac8`.
- Claim status: the rows are observations, produced by interpreting target instructions with
  `tools/x86_115.py` on native values that the harness lays out. Type and field names are descriptive only.
- Scope: the issue's behaviour criteria (every variant, scalar boundaries, counter overflow, allocation failure) for
  35 encoder functions. 27 of them had not run in any emulation packet that passes
  (`RE-005-i3907-codec-execution-census`). The other eight had run on some variants: `RE-005-i3907-pair23-A-block-rows`
  has tag 2 of the envelope, and four #11360 packets have gossip responses.

| Sized encoder | FDE extent | Size pass | Write pass |
| --- | --- | --- | --- |
| forward frame, 7 variants | `0x5823750..0x5823892` | `0x581ec90` | `0x581f160` |
| envelope, 12 variants | `0x58230c0..0x5823207` | `0x542cfc0` | `0x542cc40` |
| gossip response | `0x5822f70..0x58230b7` | `0x5aaac40` | `0x5aaa810` |
| block with optional commit proof | `0x5822c50..0x5822f69` | inline, `0x4e05490` | inline, `0x4e055d0` |

## Rows

- `vectors.tsv`: 354 values (59, 196, 83 and 16 per encoder) with the bytes that the target returned. The target asked
  for one allocation of exactly the counted size, and capacity equals length. Another 1,000 runs of the write passes
  into vectors with room for 0, half and all but one of the bytes give the same bytes.
- `overflow.tsv`: 16,083 runs of the size passes over 72 values with a counter that has only `room` bytes left, for
  every `room` from 0 to one past the size: where the target panics and how much it had counted.
- `times.tsv`: 1,248 timestamps through `0x4eca830` (write), `0x4eca960` (size) and `0x4ecaa90` (size through a
  pointer). 32 years from -262143 to 262142, both sides of centuries and leap years, first, 60th and last day.
- `stops.tsv`: 8 inputs that do not return.

Findings:

- Tag 4 of the envelope is a record with this wire order: u64 (+0x90); rows of u64 and address set (+0); rows of u64,
  address-to-u64 map and address set (+0x18); address set (+0x98); optional address-to-timestamp map (+0x30 as a ring,
  +0x38 as a B-tree); address set (+0x50); address set (+0x68); u64 (+0x80); one byte (+0x88).
- The three timestamp encoders apply the same formula as the header encoder: seconds since 1970 as a zigzag varint,
  then the nanoseconds.
- A counted size above `isize::MAX` goes to the capacity-overflow handler (align 0). A sum above `u64::MAX` panics in
  `enc/write.rs:78:9`.

## Rust comparison

`src/bincode-fork/src/state_record.rs` had the outer record only. This change adds `SetRow`, `GroupRow`, `DatedRow` and
`RecordTail`. `tests/envelope_emulation_115.rs` compares the bytes and size of all 354 values, the counter on all 16,083
overflow runs, and all 1,248 timestamps with both `DatedRow` and `BlockHeaderWire`. All agree. The rows of `stops.tsv`
are recorded but not compared: Rust reports an overflow as an error where the target panics.

## Controls

- Each of the 409 conditional branches of the 35 functions that ran was inverted. 370 change a result. The other 39
  are listed in `verification.json`. 38 test the last call's status, and both arms then store the same Ok value. One
  is the tree ascent in `0x542c500`, which counts keys and never reads them.
- `rust_mutants.py`: 10 wrong Rust models fail the test.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-envelope-emulation/verify.py
python3 -B research/work-items/RE-005-i3907-envelope-emulation/rust_mutants.py
(cd src/bincode-fork && cargo test --offline --locked --test envelope_emulation_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- The native values come from the harness, not from target code, so the layouts are as good as the reads that these
  encoders make. Padding is filled with a marker byte.
- The allocator, memcpy, the allocation-error handler and the panic entries are models.
- 3,636 of the 4,485 instructions ran. `verification.json` lists the others: paths for an error that the counter and
  the vector never return, unwinding, and tree walks of eight levels and more.
- Nothing here establishes which peer sends these messages.
