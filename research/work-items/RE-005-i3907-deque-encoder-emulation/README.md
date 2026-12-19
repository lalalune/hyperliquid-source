# RE-005 #3907: the #115 ring-buffer sequence encoder 0x5826dc0 interpreted into a real byte vector

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes. No byte windows are registered.
  `0x5826dc0` is registered to consensus and stays there. This packet tests the serialization side: the
  fork's `Vec<u8>` writer and the sequence encoding.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `55622beffe`.
- Claim status: the rows are observations, produced by interpreting the target instructions. Calling the
  element a `([u8; 20], u64)` pair is an inference from the field accesses (20 bytes at `+0`, a u64 at `+0x18`,
  stride 32).
- Scope: the issue's item "one container encoder for exact bytes". Interpreted bodies:

| Body | Role | Instructions interpreted |
| --- | --- | ---: |
| `0x5826dc0..0x5826f41` | ring-buffer sequence encoder | 99 of 112 |
| `0x5822910..0x5822b90` | u64 varint writer into `Vec<u8>` | 93 of 168 |
| `0x5963a10..0x5963a9e` | byte-vector growth | 39 of 41 |
| `0x5963650..0x5963739` | allocate or reallocate | 57 of 74 |

  The 13 instructions of `0x5826dc0` that were not reached are the error-forwarding arms after `0x5822910`
  (`0x5826e2a..0x5826e3d`, `0x5826f08..0x5826f22`) and one alignment `nop`. `0x5822910` stores only the OK word
  (8); its allocation failures do not return. So those arms are unreachable from these inputs.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-deque-encoder-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-deque-encoder-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test deque_encoder_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output.

## Evidence

`verify.py` checks the digest and the FDE extent of each body. It also checks that the slots it serves are the
ones `.rela.dyn` binds: `0x64df480` is malloc `0x6355830`, `0x64df588` is realloc `0x635a7a0`, `0x64df498` is the
allocation-error handler `0x141e264`, and `0x64df508` is memcpy (GLOB_DAT). A recorded bump arena serves
malloc, realloc and memcpy. When a row asks for it, the arena refuses the n-th request.

Inputs: 123 ring layouts (deque capacity 0, 1, 2, 3, 5 or 8, every head slot and every length) times eight starting
writer capacities (0, 1, 8, 20, 21, 29, 30, 64). Element `i` holds the bytes `0x11*i + k` and one of ten u64 values
that cross every varint width. For 9 full rings (capacity 5 with writer capacity 0 or 21; capacity 8 with writer
capacity 8), each allocation request is refused in turn. That gives 1,064 rows: 984 complete and 80 refused.

### Observed behaviour

1. The logical length is written first with `0x5822910`, also for an empty deque (`00`).
2. The ring is walked as two slices. The first runs from `head` to `min(cap, head + len)`; the second from 0
   onward. Every head and wrap position gives the bytes of the logical sequence.
3. For each element, the 20 bytes go through one reserve check. If fewer than 20 bytes are free
   (`cmpq $0x13` / `jbe`), the code calls `0x5963a10(vec, len, 20, 1, 1)`. Then the u64 goes through
   `0x5822910`, which grows for the marker and then separately for the payload.
4. Growth asks for `max(8, 2*cap, len + additional)`. Starting from an empty writer with five elements, the
   requests are 8, 21, 42 and 84.
5. A refused request reaches `0x141e264(1, size)` and does not return. The bytes written so far stay in the
   vector. With refusal 3 of the capacity-5 ring and an empty writer, the vector holds the length and the first 20-byte array, and
   its capacity is 21.

### Target mutation controls

Three one-byte edits of `0x5826dc0` change rows or halt (counts in `verification.json`): the reserve threshold
`0x13 -> 0x14`, the element stride `0x20 -> 0x18`, and `cmovae -> cmovb` in the head wrap. A fourth candidate was
dropped because its edit does not change behaviour. The edit was `ja -> jae` at `0x5826e1d`. It differs only when the
second slice is empty, where both arms produce the same output.

## Implementation and comparison

[`src/bincode-fork/tests/deque_encoder_emulation_115.rs`](../../../src/bincode-fork/tests/deque_encoder_emulation_115.rs)
rebuilds each ring in a `VecDeque<([u8; 20], u64)>` with the same capacity, head slot and slice split. It asserts
that layout with `as_slices`. It then encodes the ring through `EncoderImpl<VecWriter>` with `standard()` into
`VecWriter::with_capacity(writer_cap)`. A counting global allocator in that test binary records every allocation
and reallocation size during `encode`.

All 984 complete rows match:
- the output bytes;
- the final length and capacity;
- the full sequence of allocation sizes.

No crate source changed. The 80 refused rows are target-only, because the Rust writer returns
`EncodeError::Other("allocation failed")` where the target does not return.

`rust_mutants.py` applies four wrong models to `src/bincode-fork/src/enc.rs` and restores the file afterwards:

| Wrong model | Result |
| --- | --- |
| `try_reserve_exact` instead of amortized growth | fails |
| u64 marker and payload in a single write | fails on capacity |
| 20-byte array written one byte at a time | fails on allocations |
| ring slices iterated in the wrong order | fails on bytes |

## Results and limitations

- 1,064 rows. Rust agrees with 984 of the 984 comparable rows on bytes, capacity and allocation sizes. Target
  mutants: 3 of 3 detected. Rust mutants: 4 of 4 detected.
- malloc, realloc and memcpy are test doubles. The growth policy comes from the interpreted `0x5963a10` and
  `0x5963650`, not from the doubles.
- The Rust ring layout relies on std's `VecDeque` keeping the exact requested capacity and the head position
  after pops. The test asserts both, so it fails loudly if std changes.
- Not covered: the 4- and 8-byte payload growth arms of `0x5822910` (`0x5822a70..0x5822b8b`), which need a
  writer that is full exactly at a wide payload. Big-endian configuration. Other element types.
- Next question: which registered serialization encoders call this writer with element types that
  `src/bincode-fork` does not yet model? Interpreting one of them would extend the encoder vectors beyond this
  pair type.

## Addendum: refused rows checked on the Rust side

The 80 refused rows above were target-only when this packet landed.
[`src/bincode-fork/tests/deque_encoder_refusal_115.rs`](../../../src/bincode-fork/tests/deque_encoder_refusal_115.rs)
now replays them. It uses the same ring rebuild, and its global allocator returns null for the n-th request. On
every row bincode-fork returns `EncodeError::Other("allocation failed")` where #115 calls `0x141e264(1, size)`.
In all 80 of 80 rows, the vector it leaves behind matches the target's: bytes, length, capacity and the requests
up to the refused one. `vectors.tsv` and `verify.py` are unchanged.

Three of the four Rust mutants of `rust_mutants.py` also fail this refusal-only test: exact reserve, the byte
array written one byte at a time, and the ring slices in the wrong order. The fourth, u64 marker and payload in
one write, passes it because no refused request in these rows is a u64 payload reservation. The complete-row
test kills it, and [RE-005-i3907-scalar-encoder-emulation](../RE-005-i3907-scalar-encoder-emulation/README.md)
covers refusals at the payload.

```sh
(cd src/bincode-fork && cargo test --offline --test deque_encoder_refusal_115)
```
