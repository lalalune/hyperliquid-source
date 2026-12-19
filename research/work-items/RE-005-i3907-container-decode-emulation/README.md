# RE-005 #3907: container decoders of node #115 interpreted on truncated, oversized and over-limit input

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes. No byte windows are registered.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `909934a4d3`.
- Claim status: the rows are observations, produced by interpreting the target instructions. Semantic
  names (Vec<u8>, Vec<T>) come from earlier packets and are inferences.
- Scope: this packet covers decode-side container behaviour on failure, which the issue lists under "Encoder
  behavior vectors" ("add truncated, oversized and over-limit containers on the decode side. Compare bytes,
  cursor and budget on failure"). It covers three bodies, and the two u64 length readers they call:

| Body | Role | Instructions interpreted |
| --- | --- | ---: |
| `0x5824b60..0x5824c59` | `Vec<u8>` decode, length through `0x5821250` | 76 of 77 |
| `0x232bd60..0x232be87` | second `Vec<u8>` copy, length through `0x2cd7ac0` | 84 of 92 |
| `0x5824570..0x582483c` | `Vec<T>` decode, 400-byte `T`, element decoder passed in RDX | 138 of 164 |
| `0x5821250..0x5821335`, `0x2cd7ac0..0x2cd7ba5` | u64 length readers (with `0x58225c0`, `0x5822700`) | 60 of 69 each |

  Not covered: encoders. Element decoders other than the test double below. Allocation failure inside Rust.
  The unclaim-underflow panic. Unwind landing pads.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-container-decode-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-container-decode-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test container_decode_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output. `verify.py --write` regenerates [vectors.tsv](vectors.tsv) (155 rows, SHA-256 in
[verification.json](verification.json)).

## Evidence

`verify.py` checks the target digest (inside `tools/x86_115.py`) and each body's FDE extent. It also checks every
GOT slot it serves against `.rela.dyn` before any run:

| Slot | Target | Served by |
| --- | --- | --- |
| `0x64e6c38`, `0x64e6c40`, `0x64e7f78` | `0x58225c0`, `0x5822700`, `0x5822700` | real code |
| `0x64df598` | `0x6355900` (`calloc`) | bump allocator, zero-filled, or refusal |
| `0x64df480` | `0x6355830` (`malloc`) | bump allocator or refusal |
| `0x64df508` | `memcpy` (GLOB_DAT) | copy |
| `0x64df4a0` | `0x635de30` (sized dealloc) | recorded |
| `0x64df498` | `0x141e264` (allocation error) | recorded; stops the run because it does not return |
| `0x64ebb98` | `0x59633b0` (`grow_one`) | test double that doubles the capacity |
| `0x64df848` | `0x1681e40` (panic with `Location`) | recorded; `0x64b0ff0` is `z_forks/bincode-fork/src/de/decoder.rs:93:13` |
| direct `0x5b50990` | element drop of `Vec<T>` | recorded with its length |

The decoder state is `{limit flag, limit, slice ptr, slice len, bytes_read}` at `+0x00..+0x28`. Each row records the
result, its capacity, the consumed input and the stored `bytes_read`. The `Vec<T>` element is a test double that
reads one byte with no charge. `0xEE` gives `InvalidBooleanValue(0xEE)`. An empty slice gives
`UnexpectedEnd { additional: 1 }`. Any other byte gives 400 copies of that byte.

### Observed behaviour

**Both `Vec<u8>` copies, 62 rows each.** The two copies return the same row for every input.

1. With a limit, the u64 length read charges 8 bytes before it reads, whatever the encoding. Rows with a limit of 0
   or 7 fail with nothing consumed and `bytes_read = 8`.
2. Next the payload length is charged. If the addition overflows, the result is `LimitExceeded` and `bytes_read`
   is unchanged (rows with start `2^64-9` and `2^64-13`, and length `2^64-1`). Otherwise the sum is stored first
   and then compared, so a refused charge stays recorded (limit 12: `bytes_read = 13`).
3. Only then is the length checked against the remaining slice: `InvalidBytesLength` (tag 1). The prefix stays
   consumed and the charge stays recorded (`09616263`, limit 100: consumed 1, `bytes_read = 17`). When the limit
   and the slice both refuse, the limit wins (`09616263`, limit 5).
4. `calloc(1, len)` is called only for a nonzero length. An empty vector uses the dangling pointer 1. Payloads
   shorter or longer than the length, and noncanonical `FB`/`FC`/`FD` prefixes, act on the decoded length only.
   Lengths of 40, `2^16`, `2^32+5`, `2^63-1`, `2^63` and `2^64-1` all fail the slice check before any allocation.
5. A refused `calloc` reaches `0x141e264` with `(1, len)` after the prefix is consumed and the payload is charged.
6. `0x232bd60` checks the remaining slice a second time after allocation (`0x232be21..0x232be42`). That path builds
   `UnexpectedEnd { additional: len - remaining }` and frees the buffer. No row reaches it, because nothing
   between the two checks moves the slice. In both copies the `len >= 2^63` capacity-error branch (`0x5824be7`,
   `0x232bdf4`) is not reached either, because the slice check comes first.

**`Vec<T>` with 400-byte `T`, 26 rows plus one refusal.**

1. The charge is `len * 400`. A multiply overflow (`len = 2^64/400 + 1`) or an add overflow gives `LimitExceeded`
   with `bytes_read` unchanged. Otherwise the sum is stored and then compared (limit 807: `bytes_read = 808`).
2. The initial allocation is `malloc(min(len, 2621) * 400)`. `2621 = 0xa3d`, or 1 MiB / 400. There is no
   allocation for `len = 0`. For 2,622 elements, `grow_one` is called once, at the 2,622nd push.
3. Before each element, with a limit, 400 is subtracted from `bytes_read` (row: start 50, limit 10,000, error at
   the second element, `bytes_read = 50 + 8 + 1200 - 800 = 458`).
4. An element error is the niche value `0x8000000000000000` in the first word of the element. The error moves to
   the output, the decoded elements are dropped (`drop_elements(k)`), and the buffer is freed with its full
   capacity in bytes.
5. When the length is huge but the charge fits (`len = 2^64/400`), the decoder allocates only 2621 elements and
   then fails on the first missing element: `UnexpectedEnd(1)`, consumed 10.
6. A refused `malloc` reaches `0x141e264` with `(8, size)`.

### Target mutation controls

Six one-byte edits of the target code each change rows (counts in `verification.json`). Three are in
`0x5824b60`: the add-overflow branch, the limit compare and the slice check. One is the slice check of
`0x232bd60`. Two are in `0x5824570`: the limit compare and the per-element refund amount.

## Implementation and comparison

[`src/bincode-fork/tests/container_decode_emulation_115.rs`](../../../src/bincode-fork/tests/container_decode_emulation_115.rs)
reads `vectors.tsv`. It decodes each row with the crate's `Vec::<u8>::decode` or `Vec::<Rec400>::decode` and
compares:

- the result or the exact error;
- the remaining slice length and the stored `bytes_read`, on success and on failure;
- the capacity (`Vec<u8>` always; `Vec<T>` when no growth happened);
- the number of elements dropped on failure;
- the initial allocation size, against `MAX_PREALLOCATION_SIZE / 400`.

All 124 `Vec<u8>` rows and 26 `Vec<T>` rows match. No Rust source change was needed. The 5 refusal rows are
target-only, because Rust aborts on allocation failure.

`rust_mutants.py` applies four wrong models to `src/bincode-fork/src/de.rs` and restores the file afterwards:

| Wrong model | Result |
| --- | --- |
| slice check before the charge | fails on the budget |
| charge stored only when it is within the limit | fails on the budget |
| no refund before each element | fails on the budget |
| a 2 MiB preallocation | fails on the allocation size |

## Results and limitations

- 155 rows: 124 `Vec<u8>`, 26 `Vec<T>`, 5 allocation refusals. Rust agrees with 150 of the 150 comparable rows.
  Target mutants: 6 of 6 detected. Rust mutants: 4 of 4 detected.
- The element decoder, `grow_one` and the allocator are test doubles. Their behaviour is not evidence about the
  target. The capacity after growth (5,242) shows only that the double and `Vec` agree.
- Encoder vectors (`0x5822b90`, `0x58220e0`, a container encoder) are not in this packet.
  [RE-005-varint-size-state-rust-115](../RE-005-varint-size-state-rust-115/README.md) and
  [RE-005-node115-varint-cstring-emulation](../RE-005-node115-varint-cstring-emulation/README.md) cover the scalar
  writers and counters, but in separate crates and not through `src/bincode-fork`.
- Next question: does `src/bincode-fork`'s `Vec<T>` encoder agree with an interpreted container encoder that
  writes to a `Vec<u8>` (the length via `0x5822910`, then the elements), including allocation refusal part way?
