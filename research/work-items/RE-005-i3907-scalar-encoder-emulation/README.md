# RE-005 #3907: the #115 scalar varint encoders on the counting writer and the byte vector

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes. No byte windows are registered;
  the four encoder bodies already have identity windows. This packet adds behaviour vectors only.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `5e4ffe63b6`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The type names
  (u64, usize, u32) come from the registered windows and the value thresholds, not from symbols.
- Scope: the issue's item "Emulate `0x5822b90` (varint usize), `0x58220e0` (u32) ... compare bytes, cursor and
  budget on failure", and the gaps left by [RE-005-i3907-deque-encoder-emulation](../RE-005-i3907-deque-encoder-emulation/README.md):
  the 2-, 4- and 8-byte growth arms of `0x5822910` and allocation failure checked on the Rust side.
  Excluded: big-endian and fixed-int configurations (no such instance is interpreted here), i128/u128.

| Body (FDE extent) | Role | Instructions interpreted |
| --- | --- | ---: |
| `0x5822850..0x5822904` | u64 varint into the size-counting writer (counter at `[rsi]`) | 53 of 53 |
| `0x5822b90..0x5822c44` | usize varint into the size-counting writer (counter at `[rsi]`) | 53 of 53 |
| `0x58220e0..0x5822157` | `u32` encode; the counter sits at `[rdx+0x10]` of the encoder | 35 of 35 |
| `0x5822910..0x5822b90` | u64 varint into `Vec<u8>` `{cap, ptr, len}` at `[rsi]` | 168 of 168 |
| `0x5963a10..0x5963a9e` | byte-vector growth | 39 of 41 |
| `0x5963650..0x5963739` | allocate or reallocate | 57 of 74 |

The two instructions of `0x5963a10` not reached (`0x5963a1f`, `0x5963a21`) are the capacity-overflow call
`0x64df498(0, ..)` taken when `len + additional` carries or the element size is zero. The 17 instructions of
`0x5963650` not reached are its aligned-allocation arms; every request here has alignment 1.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-scalar-encoder-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-scalar-encoder-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test scalar_encoder_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output.

## Evidence

`verify.py` checks the digest and the FDE extent of each body. It checks that the GOT slots it serves are the
ones `.rela.dyn` binds: `0x64df480` malloc `0x6355830`, `0x64df588` realloc `0x635a7a0`, `0x64df498` the
allocation-error handler `0x141e264`, `0x64df520` the add-overflow panic `0x1681da0`, and `0x64df508` memcpy
(GLOB_DAT). It also reads the panic Location every overflow arm passes in `rdi`: `0x64b0ef0` holds a relocated
pointer to `0x439c31` (`z_forks/bincode-fork/src/enc/write.rs`, 37 bytes), line 78, column 9.

Inputs:

- Counting rows: eleven u64/usize values (0, 1, 250, 251, 252, 0xFFFF, 0x10000, 0xFFFFFFFF, 2^32, u64::MAX,
  0x0123456789ABCDEF; the eight that fit for u32) times eleven starting counters (0, 1, 1000 and
  u64::MAX - 9, -8, -5, -4, -3, -2, -1, -0). 330 rows.
- Byte-vector rows: the eleven values times prefilled length 0 or 5 times free space 0..10, so every arm
  meets a vector that is full exactly at the marker or at the 2-, 4- or 8-byte payload. Each row that
  allocates is repeated with its first, second, ... request refused. 242 complete and 104 refused rows.

676 rows in [vectors.tsv](vectors.tsv); counts and coverage in [verification.json](verification.json).

### Observed behaviour

1. Widths: values below 251 take one byte; below 0x10000 the marker `fb` and two bytes; below 2^32 `fc` and four
   bytes; otherwise `fd` and eight bytes, little-endian. `0x58220e0` has no 9-byte arm.
2. The counting writer adds the marker and the payload as two checked additions. On overflow the code calls
   `0x1681da0` with Location `0x64b0ef0` and never returns. A marker added before the payload overflows stays
   in the counter: from u64::MAX - 4, the value 2^32 leaves u64::MAX - 3. From u64::MAX even the marker
   overflows and the counter is unchanged.
3. `0x5822910` reserves 1 byte for the marker, writes it and stores the new length, then reserves the payload
   width separately when fewer bytes are free (`cmpq $1/$3/$7`, `jbe`). Growth asks for
   `max(8, 2*cap, len + additional)`.
4. A refused request reaches `0x141e264(1, size)` and does not return. The vector keeps what was written: if
   the payload request is refused, the marker is already in the vector and its length counts it.

### Target mutation controls

Seven one-byte edits each change rows: the 2-byte reserve threshold `0x5822969` (12 rows), the 8-byte reserve
threshold `0x58229e1` (12), the 3-byte width threshold `0x582293e` (26), the 9-byte overflow checks of
`0x5822b90` at `0x5822c24` (3) and of `0x5822850` at `0x58228e4` (3), the 5-byte overflow check of `0x58220e0` at
`0x5822133` (2), and its one-byte threshold at `0x58220e4` (10).

## Implementation and comparison

[`src/bincode-fork/tests/scalar_encoder_emulation_115.rs`](../../../src/bincode-fork/tests/scalar_encoder_emulation_115.rs)
replays every row through `EncoderImpl` with `standard()`:

- counting rows on `SizeWriter::with_initial(start)` with `write_u64`, `write_usize` or `u32::encode`;
- byte-vector rows on `VecWriter::with_capacity(prefill + free)` holding the same prefix, with `write_u64`. A
  global allocator in that test binary records every request and returns null for the refused one.

All 676 rows agree on the final counter, or on bytes, length, capacity and the full sequence of allocation
sizes, including the 104 refused rows. No crate source changed.

Termination differs and is asserted as such. Where #115 panics with Location `enc/write.rs:78:9`, bincode-fork
returns `EncodeError::Other("size overflow")`; where #115 calls `0x141e264`, it returns
`EncodeError::Other("allocation failed")`. The writer state left behind is the target's in both cases.

`rust_mutants.py` applies four wrong models to `src/bincode-fork/src/enc.rs` and restores the file afterwards:

| Wrong model | Result |
| --- | --- |
| size writer saturates instead of failing | fails |
| u32 marker and payload in one write | fails |
| one-byte threshold 252 instead of 251 | fails |
| `try_reserve_exact` instead of amortized growth | fails |

## Results and limitations

- 676 rows; Rust agrees with all 676 on counter, bytes, capacity and allocations. Target mutants: 7 of 7
  detected. Rust mutants: 4 of 4 detected. All four varint bodies are covered instruction for instruction.
- malloc, realloc and memcpy are test doubles. The growth policy comes from the interpreted `0x5963a10` and
  `0x5963650`.
- The panic versus error difference is a modelling choice of the crate, not a match. A reconstruction that
  must abort where #115 aborts needs a separate decision; this packet records the target behaviour.
- Not covered: big-endian and fixed-int configurations, i128/u128 and signed encoders, and the
  capacity-overflow arm of `0x5963a10`.
- Next question: which registered container encoders over `SizeWriter` (the `encode_to_vec` size pass) carry
  element types that `src/bincode-fork` does not model yet?
