# RE-005 #3907: five #115 record decoders cut at every byte and at every budget claim

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes. No byte windows are registered;
  the five record bodies and their callees already have compared identity windows
  ([addr20-u64](../RE-005-node115-serialization-addr20-u64-decode/README.md),
  [addr20-signature](../RE-005-node115-serialization-addr20-signature-decode/README.md)). This packet adds
  behaviour vectors only.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `c5431d485c`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The record
  shapes (`[u8; 20]`, `u64`, signature of eight `u64` limbs and one byte) come from the callees and the result
  layout; type and field names are unknown.
- Scope: the issue's behaviour criteria "truncation at each field, depth/length/budget overflow ... asserting
  exact bytes plus cursor, budget and output on failure", applied to record decoders that combine the leaves of
  [RE-005-i3907-leaf-decoder-emulation](../RE-005-i3907-leaf-decoder-emulation/README.md). Containers of
  records are not covered.

| Record | Body (FDE extent) | Fields | Ok layout |
| --- | --- | --- | --- |
| `addr_u64` | `0x29356c0..0x29357a4` | `[u8; 20]`, `u64` | tag `+0`, address `+8`, u64 `+0x20` |
| `addr_sig_a` | `0x2455370..0x245551c` | `[u8; 20]`, signature | address `+8`, limbs `+0x20`, byte `+0x60` |
| `addr_sig_b` | `0x24e80f0..0x24e829c` | same instructions as `addr_sig_a` | same |
| `addr_sig_c` | `0x29357b0..0x293595c` | same instructions as `addr_sig_a` | same |
| `addr_u64_sig` | `0x2935960..0x2935ad7` | `[u8; 20]`, `u64`, signature | address `+8`, u64 `+0x20`, limbs `+0x28`, byte `+0x68` |

The result is `Result<Record, DecodeError>` with a qword tag (0 Ok, 1 Err) and the error at `+8`.
Callees, interpreted as target code: `[u8; 20]` leaf `0x2cd7d20`, u64 leaf `0x2cd7ac0`, signature reader
`0x2cd7830` (two calls of the four-word reader `0x2cd7d90`, then one byte), slow u64 reader `0x58225c0`
(GOT `0x64e6c38`) and invalid-integer helper `0x5822700` (GOT `0x64e6c40`, `0x64e7f78`). `verify.py` checks the
three GOT bindings against `.rela.dyn` and all 11 FDE extents first. The two panic slots of `0x2cd7d90`
(`0x64df830`, `0x64df848`) are stubs that stop the row; no row reaches them.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-record-decoder-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-record-decoder-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test record_decoder_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output.

## Evidence

The decoder argument is `DecoderImpl<SliceReader>`: limit tag at `+0`, limit at `+8`, slice pointer `+0x10`,
slice length `+0x18`, `bytes_read` `+0x20`. Every row records the result, the bytes consumed (pointer and
length must agree) and the stored `bytes_read`.

Inputs per record:

1. Three value sets (one-byte varints; mixed widths `fa`, `fb`, `fc`, `fd` including `u64::MAX`; noncanonical
   `fb 05 00`, `fc 05 00 00 00`, `fd 06 00..`), each cut at every byte and completed with 0..3 trailing bytes.
2. Invalid markers `fe` and `ff` in every varint slot (the u64 field and each of the eight limbs), followed by
   the rest of the record (fast path) and cut 0, 1 and 2 bytes after the marker (slow path).
3. The complete one-byte and mixed-width records under a limit one below, at and one above every cumulative
   claim (20, +8, +32, +32, +1); with limit `u64::MAX` and a start that makes each claim overflow; with limit
   `u64::MAX - 1` and a start that makes each claim exceed by one; two mid-range starts; limit 0.
4. The mixed-width record cut at and one byte before every field boundary, under a limit that admits it.

1,295 rows in [vectors.tsv](vectors.tsv) (`addr_u64` 126, each `addr_sig` 284, `addr_u64_sig` 317); outcomes,
coverage and mutants in [verification.json](verification.json).

### Observed behaviour

1. **Fields decode in order and the first error wins.** A failing field leaves the earlier fields consumed:
   cutting `addr_u64_sig` right after the address gives `UnexpectedEnd(1)` with cursor 20; inside the second
   limb group with the mixed-width set, cursor 49..53. The address is checked whole (`UnexpectedEnd(20 - n)`,
   nothing consumed).
2. **Each field claims before it reads, and the claims add up.** Address 20, u64 8, each four-limb group 32,
   the recovery byte 1; a complete `addr_u64_sig` ends at 93. Under limit 91 the record fails at the second
   group with cursor 25 (one-byte set) and `bytes_read` 92; under limit 92 at the recovery byte with cursor 29
   and `bytes_read` 93. The over-limit sum stays stored after `LimitExceeded`; an overflowing add leaves
   `bytes_read` unchanged (limit `u64::MAX`, start `u64::MAX - 19`: `bytes_read` stays `u64::MAX - 19`).
3. **The four-word reader refunds each limb.** `0x2cd7d90` claims 32 (`0x2cd7dad..0x2cd7dc6`, overflow bound
   `-0x21`), then stores claim minus 8 (`0x2cd7dde`) before the first limb and subtracts 8 before each later limb
   when a limit is set (`0x2cd7e13..0x2cd7e2b`); each `0x2cd7ac0` call charges 8 again. Net charge per group is 32
   whatever the encoded width, so a truncated limb leaves `bytes_read` at the group's claim.
4. **Varint slots behave as the leaves do.** Inside a record, a slot with more than 8 bytes left uses the fast
   path, otherwise the slow reader (marker consumed before the error). Invalid markers give
   `InvalidIntegerType { expected: U32 (fast) / U64 (slow), found: U128 / Reserved }` with the cursor at the
   marker (fast) or after it (slow). Noncanonical encodings are accepted.
5. The three `addr_sig` bodies give identical rows (checked in `verify.py`).

All instructions of the five record bodies, `0x2cd7d20`, `0x2cd7ac0`, `0x2cd7830` and `0x5822700` are interpreted.
`0x2cd7d90` misses only its two panic calls (`0x2cd7f92..0x2cd7fac`: a `0x13` result tag, which `0x2cd7ac0`
never returns, and a refund below 8, impossible after a 32-byte claim). `0x58225c0` misses only the complete
8-byte payload arm `0x582265b..0x582267a`, unreachable from the u64 leaf as recorded in the leaf packet.

### Target mutation controls

Eleven one-byte edits each change rows: the address Ok-tag compare in each of the four record shapes
(`0x29356ef`, `0x24553aa`, `0x24e812a`, `0x29357ea`), the u64 Ok-tag compare of `addr_u64` (`0x2935714`), the
signature Err-tag compare of `addr_u64_sig` (`0x29359e8`), the four-word overflow bound (`0x2cd7db0`), the
four-word limit compare (`0x2cd7dc6`, `jbe`->`jb`), the first-limb refund (`0x2cd7de1`), the recovery-byte
overflow check (`0x2cd78ce`) and the recovery-byte limit compare (`0x2cd78e0`, `jae`->`ja`). Changed-row
counts are in `verification.json`.

## Implementation and comparison

[`src/bincode-fork/tests/record_decoder_emulation_115.rs`](../../../src/bincode-fork/tests/record_decoder_emulation_115.rs)
replays every row through `DecoderImpl::with_initial_bytes_read(SliceReader::new(input), config, start)` and
decodes `([u8; 20], u64)`, `([u8; 20], BlockSignature)` or `([u8; 20], u64, BlockSignature)` with the crate's
tuple and `BlockSignature` impls (`src/bincode-fork/src/de.rs`). It compares the value or the exact
`DecodeError`, the remaining slice length and `bytes_read`. All 1,295 rows agree. No crate source changed.

`rust_mutants.py` applies four wrong models to `src/bincode-fork/src/de.rs` and restores the file afterwards:

| Wrong model | Result |
| --- | --- |
| signature reserves all eight limbs at once | fails |
| limbs are not refunded before each u64 read | fails |
| recovery byte read without a budget charge | fails |
| four-word group charged after its limbs | fails |

## Results and limitations

- 1,295 rows; Rust agrees with all 1,295 on result, cursor and budget. Target mutants: 11 of 11 detected.
  Rust mutants: 4 of 4 detected.
- `BlockSignature` in the crate was written for the other code unit's signature reader `0x5821020`; these rows
  show it also matches `0x2cd7830`/`0x2cd7d90` as called from these records.
- Not covered: the record decoders whose callers wrap them in containers (vectors and maps of these records),
  the other copy of the four-word reader `0x5821540`, and every record decoder outside these five.
- Next question: run a container decoder whose element is one of these records (a `Vec` of
  `([u8; 20], signature)` rows), and check the length claim against the per-element claims and the cursor on a
  failure inside the n-th element.
