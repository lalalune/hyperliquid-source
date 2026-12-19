# RE-005 #3907: the #115 varint writers with a byte-order argument, in both byte orders

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes. No byte windows are registered;
  this packet adds behaviour vectors only.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `5e4ffe63b6`.
- Claim status: rows and the call-site census are observations. "Byte order 1 is big-endian" is an inference
  from the instructions (`rolw $8`, `bswapl`, `bswapq` when `dl` is non-zero). That it corresponds to the fork's
  `Endian::Big` is an inference from the Rust side agreeing.
- Scope: the gap "big-endian configuration" that [RE-005-i3907-scalar-encoder-emulation](../RE-005-i3907-scalar-encoder-emulation/README.md)
  and [RE-005-i3907-deque-encoder-emulation](../RE-005-i3907-deque-encoder-emulation/README.md) left open, on the
  second copy of the fork's writers. That copy takes the byte order as an argument; the `0x58....` copy does
  not. Excluded: fixed-int configuration, signed and 128-bit encoders.

| Body (FDE extent) | Role | Instructions interpreted |
| --- | --- | ---: |
| `0x2935e30..0x29360d8` | u64 varint into `Vec<u8>` `{cap, ptr, len}` at `[rsi]`; value in `rcx`, byte order in `dl` | 185 of 185 |
| `0x2935c50..0x2935e2c` | u32 varint, same interface | 134 of 134 |
| `0x231e050..0x231e0de` | byte-vector growth of this code unit | 39 of 41 |
| `0x231dc90..0x231dd79` | allocate or reallocate | 57 of 74 |

The instructions of the growth pair that are not reached are the capacity-overflow call and the
aligned-allocation arms; every request here has alignment 1.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-ordered-varint-emulation/verify.py          # rows, census, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-ordered-varint-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test ordered_varint_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output.

## Evidence

`verify.py` checks the digest and the FDE extent of each body. It checks that the GOT slots it serves are the
ones `.rela.dyn` binds: `0x64df480` is malloc `0x6355830`, `0x64df588` is realloc `0x635a7a0`, `0x64df498` is
the allocation-error handler `0x141e264`, and `0x64df508` is memcpy (GLOB_DAT).

Inputs: 13 values crossing every width (0, 1, 250, 251, 252, 0x1234, 0xFFFF, 0x10000, 0x12345678,
0xFFFFFFFF, 2^32, u64::MAX, 0x0123456789ABCDEF; the ten that fit for u32), byte order 0 and 1, prefilled length
0 or 5, and 0 to 10 free bytes. Each row that allocates is repeated with its first, second, ... request refused.
That gives 1,372 rows in [vectors.tsv](vectors.tsv): 1,012 complete and 360 refused. Counts, coverage and the
census are in [verification.json](verification.json).

### Observed behaviour

1. The marker bytes (`fb`, `fc`, `fd`) and widths are the same in both orders. With `dl` non-zero the payload is
   byte-swapped before the store: `0x1234` is `fb 34 12` in order 0 and `fb 12 34` in order 1.
2. Growth matches the `0x58....` copy: the marker reserves 1 byte, and the payload reserves its width
   separately when fewer bytes are free. Requests are `max(8, 2*cap, len + additional)`.
3. A refused request reaches `0x141e264(1, size)` and does not return. A marker already written stays in the
   vector.

### Call-site census

`verify.py` finds every direct `call` in `.text` to the two writers: 31 sites in 10 functions (`0x232d9e0`,
`0x2455520`, `0x24e84c0`, `0x24e8690`, `0x2787e80`, `0x2a01300`, `0x2cd6de0`, `0x2cd7fb0`, `0x2cd80f0`,
`0x2e37360`). For each containing FDE it runs a must-analysis over fall-through and direct jumps. Instructions
not reached from the FDE start, such as jump-table targets and landing pads, are extra roots with `edx` unknown.
`edx` becomes known zero after `xor edx, edx`, and unknown after any call or other write to `rdx`.

**All 31 sites pass byte order 0.** A control proves the census can fail: turning `xor edx, edx` at
`0x2cd6e55` into `xor eax, eax` makes exactly `0x2cd6e5a` unknown. So the order-1 rows exercise code that
exists in #115 but that no direct caller selects. Indirect calls to these writers were not searched.

### Target mutation controls

Seven one-byte edits each change rows: each of the five `je` after `testb %dl,%dl` turned into `jne`
(`0x2935e89`, `0x2935ed5`, `0x2935f12`, `0x2935ca6`, `0x2935ce6`; 132, 88, 88, 132 and 88 rows), the 8-byte reserve
threshold `0x2935f20` (24 rows), and the u32 one-byte threshold `0x2935c5c` (44 rows).

## Implementation and comparison

[`src/bincode-fork/tests/ordered_varint_emulation_115.rs`](../../../src/bincode-fork/tests/ordered_varint_emulation_115.rs)
replays every row through `EncoderImpl` with `standard()` for order 0 and `standard().with_big_endian()` for
order 1. The writer is `VecWriter::with_capacity(prefill + free)` holding the same prefix, and the calls are
`write_u64` and `write_u32`. A global allocator in that test binary records every request and returns null for
the refused one.

All 1,372 rows agree on bytes, length, capacity and the full sequence of allocation sizes, including the 360
refused rows. No crate source changed. Where #115 calls `0x141e264`, bincode-fork returns
`EncodeError::Other("allocation failed")`; the test asserts that difference.

`rust_mutants.py` applies four wrong models to `src/bincode-fork/src/enc.rs` and restores the file afterwards:

| Wrong model | Result |
| --- | --- |
| big-endian u16 payload written little-endian | fails |
| big-endian u32 payload written little-endian | fails |
| big-endian u64 payload written little-endian | fails |
| `try_reserve_exact` instead of amortized growth | fails |

## Results and limitations

- 1,372 rows; Rust agrees with all of them. Target mutants: 7 of 7 detected. Rust mutants: 4 of 4 detected.
  Census: 31 of 31 direct call sites pass byte order 0, and the census control is detected.
- The big-endian path is checked as code, not as reachable node behaviour. No direct caller selects it.
- malloc, realloc and memcpy are test doubles.
- Not covered: fixed-int configuration (no fixed-int writer is interpreted here), signed and 128-bit encoders,
  indirect callers.
- Next question: does any `0x58....` caller or SizeWriter counterpart of these writers take a configuration
  from data rather than a constant? If none does, the node's wire format is fixed to standard little-endian
  varint, and this can be stated for the whole fork.
